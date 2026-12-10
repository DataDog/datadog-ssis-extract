# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026-Present Datadog, Inc.

# installs (or, with -uninstall, removes) the dd-ssis-extract fetcher as a sql server agent job that runs under a
# least-privilege windows account through an agent proxy. idempotent: running it again with the same arguments changes
# nothing. see readme.md next to this script.
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
  # what to extract: ssis catalog projects as <folder>\<project> patterns (-like wildcards)
  [Parameter(ParameterSetName = 'Install')][string[]]$Projects,
  # where to upload: a datadog site (e.g. datadoghq.com) or a full intake url. neither = local mode, zips stay in outroot
  [Parameter(ParameterSetName = 'Install')][string]$Site,
  [Parameter(ParameterSetName = 'Install')][string]$IntakeUrl,
  # the windows account the job runs as (DOMAIN\user, or COMPUTER\user for a local account) and its password
  [Parameter(ParameterSetName = 'Install')][pscredential]$RunAs,
  [Parameter(ParameterSetName = 'Install')][int]$HistoryDays = 7,
  # schedule: every n hours (24 = daily) starting at hh:mm, server local time
  [Parameter(ParameterSetName = 'Install')][ValidateRange(1, 24)][int]$EveryHours = 24,
  [Parameter(ParameterSetName = 'Install')][ValidatePattern('^\d{2}:\d{2}$')][string]$StartTime = '05:00',
  # optional ssis/overrides.json for the interpreter (e.g. sql server host -> datadog account mappings)
  [Parameter(ParameterSetName = 'Install')][string]$Overrides,
  # optional http proxy for the upload (default: the system proxy)
  [Parameter(ParameterSetName = 'Install')][string]$HttpProxy,
  [Parameter(ParameterSetName = 'Install')][switch]$StartNow,
  [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)][switch]$Uninstall,
  # the key file is yours, so uninstall keeps it unless you ask; it is deleted only if no other job uses it
  [Parameter(ParameterSetName = 'Uninstall')][switch]$RemoveApiKeyFile,
  # where the ssis catalog lives: '.' for this host's default instance, or HOST\INSTANCE
  [string]$SqlInstance = '.',
  [string]$JobName = 'dd-ssis-extract',
  [string]$ProxyName = 'dd_ssis_extract_proxy',
  [string]$CredentialName = 'dd_ssis_extract_cred',
  [string]$InstallDir = 'C:\dd-ssis-extract',
  [string]$OutRoot = 'C:\dd-export',
  # the api key file; created by you before install, only the run-as account (and administrators) may read it
  [string]$ApiKeyFile
)
$ErrorActionPreference = 'Stop'
if (-not $ApiKeyFile) { $ApiKeyFile = Join-Path $InstallDir 'api_key' }

function Invoke-Sql([string]$Database, [string]$Text, [hashtable]$Parameters = @{}) {
  $c = New-Object Data.SqlClient.SqlConnection "Data Source=$SqlInstance;Initial Catalog=$Database;Integrated Security=SSPI;Application Name=install-dd-ssis-extract;"
  try {
    $c.Open()
    $cmd = $c.CreateCommand()
    $cmd.CommandText = $Text
    foreach ($k in $Parameters.Keys) { [void]$cmd.Parameters.AddWithValue($k, $Parameters[$k]) }
    $t = New-Object Data.DataTable
    $r = $cmd.ExecuteReader()
    if ($r.FieldCount) { $t.Load($r) } else { $r.Close() }
    , $t
  } finally { $c.Close() }
}
function Get-Names($table, [string]$column = 'name') { @($table.Rows | ForEach-Object { $_.$column }) }

# what this installer created, per sql server instance and per account, credential or proxy, so uninstall removes only
# that and leaves objects and grants that existed before (or that another installation still uses). kept outside
# installdir on purpose: it is shared by every installation on this host whatever their installdir or job name. the
# file name is a hash of the instance, the kind and the name, so distinct instances and names never share a record.
$stateDir = Join-Path $env:ProgramData 'dd-ssis-extract\state'
$serverIdentity = ([string](Invoke-Sql master 'SELECT @@SERVERNAME AS s').Rows[0].s).ToLowerInvariant()
function Get-StatePath([string]$kind, [string]$name) {
  $sha = [Security.Cryptography.SHA256]::Create()
  $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$serverIdentity`n$kind`n$($name.ToLowerInvariant())"))
  Join-Path $stateDir ("$kind-" + (-join ($bytes | ForEach-Object { $_.ToString('x2') })) + '.json')
}
function Read-State([string]$kind, [string]$name) {
  $state = @{ created = @() }
  $path = Get-StatePath $kind $name
  if (Test-Path -LiteralPath $path) { $state.created = @((Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).created) }
  $state
}
function Save-State([string]$kind, [string]$name, $state) {
  if (-not (Test-Path -LiteralPath $stateDir)) {
    New-Item -ItemType Directory -Force $stateDir | Out-Null
    icacls $stateDir /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
  }
  $record = [ordered]@{ server = $serverIdentity; kind = $kind; name = $name; created = @($state.created | Sort-Object -Unique) }
  [IO.File]::WriteAllText((Get-StatePath $kind $name), ($record | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
}
function Remove-State([string]$kind, [string]$name) { Remove-Item -LiteralPath (Get-StatePath $kind $name) -Force -ErrorAction SilentlyContinue }

# jobs other than $JobName with a step that runs through a proxy whose credential is for this account
function Get-AccountUsers([string]$login) {
  Get-Names (Invoke-Sql msdb 'SELECT DISTINCT j.name FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id JOIN dbo.sysproxies p ON p.proxy_id = s.proxy_id JOIN sys.credentials c ON c.credential_id = p.credential_id WHERE c.credential_identity = @login AND j.name <> @job' @{ '@login' = $login; '@job' = $JobName })
}
function Get-ProxyUsers([string]$proxy) {
  Get-Names (Invoke-Sql msdb 'SELECT DISTINCT j.name FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id JOIN dbo.sysproxies p ON p.proxy_id = s.proxy_id WHERE p.name = @proxy AND j.name <> @job' @{ '@proxy' = $proxy; '@job' = $JobName })
}

# revokes and drops what this installer granted or created for an account, unless another job still runs as it
function Remove-AccountGrants([string]$login) {
  $others = Get-AccountUsers $login
  if ($others) { "kept the grants and logins of ${login}: still used by $($others -join ', ')"; return }
  $owned = (Read-State account $login).created
  foreach ($item in $owned | Where-Object { $_ -like 'folder:*' }) {
    $folder, $permission = $item.Substring(7) -split '\|'
    Invoke-Sql SSISDB 'DECLARE @u int = DATABASE_PRINCIPAL_ID(@login), @f bigint = (SELECT folder_id FROM catalog.folders WHERE name = @folder); IF @u IS NOT NULL AND @f IS NOT NULL AND EXISTS (SELECT 1 FROM catalog.explicit_object_permissions WHERE object_type = 1 AND object_id = @f AND principal_id = @u AND permission_type = @p) EXEC catalog.revoke_permission 1, @f, @u, @p' @{ '@login' = $login; '@folder' = $folder; '@p' = [int]$permission } | Out-Null
  }
  foreach ($item in $owned | Where-Object { $_ -like 'role:*' }) {
    $db, $role = $item.Substring(5) -split '\|'
    if ($role -notin 'ssis_logreader', 'SQLAgentReaderRole') { continue }
    Invoke-Sql $db "DECLARE @q sysname = QUOTENAME(@login); IF IS_ROLEMEMBER(@role, @login) = 1 EXEC (N'ALTER ROLE [$role] DROP MEMBER ' + @q)" @{ '@login' = $login; '@role' = $role } | Out-Null
  }
  foreach ($db in 'SSISDB', 'msdb') {
    if ($owned -notcontains "user:$db") { continue }
    Invoke-Sql $db 'DECLARE @q sysname = QUOTENAME(@login); IF DATABASE_PRINCIPAL_ID(@login) IS NOT NULL EXEC (N''DROP USER '' + @q)' @{ '@login' = $login } | Out-Null
  }
  if ($owned -contains 'login') {
    Invoke-Sql master 'DECLARE @q sysname = QUOTENAME(@login); IF SUSER_ID(@login) IS NOT NULL EXEC (N''DROP LOGIN '' + @q)' @{ '@login' = $login } | Out-Null
  }
  Remove-State account $login
  "removed what the installer had granted or created for $login ($(@($owned).Count) item(s)); anything that existed before is kept"
}

if ($Uninstall) {
  # the job says which proxy, credential and account it used; the parameters are the fallback when it is already gone
  $bound = (Invoke-Sql msdb 'SELECT TOP 1 p.name AS proxy, c.name AS credential, c.credential_identity AS login FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id JOIN dbo.sysproxies p ON p.proxy_id = s.proxy_id JOIN sys.credentials c ON c.credential_id = p.credential_id WHERE j.name = @job' @{ '@job' = $JobName }).Rows
  $proxy = if ($bound.Count) { $bound[0].proxy } else { $ProxyName }
  $credential = if ($bound.Count) { $bound[0].credential } else { $CredentialName }
  $login = if ($bound.Count) { $bound[0].login } else { @(Get-Names (Invoke-Sql master 'SELECT credential_identity FROM sys.credentials WHERE name = @cred' @{ '@cred' = $credential }) 'credential_identity') | Select-Object -First 1 }

  Invoke-Sql msdb 'IF EXISTS (SELECT 1 FROM dbo.sysjobs WHERE name = @job) EXEC dbo.sp_delete_job @job_name = @job' @{ '@job' = $JobName } | Out-Null
  "removed job '$JobName'"
  if (Test-Path -LiteralPath $ApiKeyFile) {
    $keyUsers = Get-Names (Invoke-Sql msdb 'SELECT DISTINCT j.name FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id WHERE CHARINDEX(@key, s.command) > 0' @{ '@key' = $ApiKeyFile })
    if (-not $RemoveApiKeyFile) { "kept the key file $ApiKeyFile (pass -RemoveApiKeyFile to delete it)" }
    elseif ($keyUsers) { "kept the key file ${ApiKeyFile}: still used by $($keyUsers -join ', ')" }
    else { Remove-Item -LiteralPath $ApiKeyFile -Force; "removed the key file $ApiKeyFile" }
  }

  $others = Get-ProxyUsers $proxy
  if ($others) { "kept proxy '$proxy': still used by $($others -join ', ')" }
  else {
    $owned = (Read-State proxy $proxy).created
    if ($owned -contains 'proxy') {
      Invoke-Sql msdb 'IF EXISTS (SELECT 1 FROM dbo.sysproxies WHERE name = @proxy) EXEC dbo.sp_delete_proxy @proxy_name = @proxy' @{ '@proxy' = $proxy } | Out-Null
      "removed proxy '$proxy'"
    } elseif ($owned -contains 'subsystem') {
      Invoke-Sql msdb 'IF EXISTS (SELECT 1 FROM dbo.sysproxies WHERE name = @proxy) EXEC dbo.sp_revoke_proxy_from_subsystem @proxy_name = @proxy, @subsystem_name = N''CmdExec''' @{ '@proxy' = $proxy } | Out-Null
      "revoked CmdExec from the pre-existing proxy '$proxy'"
    }
    $stillBound = Get-Names (Invoke-Sql msdb 'SELECT p.name FROM dbo.sysproxies p JOIN sys.credentials c ON c.credential_id = p.credential_id WHERE c.name = @cred' @{ '@cred' = $credential })
    if ((Read-State credential $credential).created -contains 'credential' -and -not $stillBound) {
      Invoke-Sql master 'DECLARE @q sysname = QUOTENAME(@cred); IF EXISTS (SELECT 1 FROM sys.credentials WHERE name = @cred) EXEC (N''DROP CREDENTIAL '' + @q)' @{ '@cred' = $credential } | Out-Null
      Remove-State credential $credential
      "removed credential '$credential'"
    }
    Remove-State proxy $proxy
  }

  if ($login) { Remove-AccountGrants $login }

  $script = Join-Path $InstallDir 'dd-ssis-extract.ps1'
  $users = Get-Names (Invoke-Sql msdb 'SELECT DISTINCT j.name FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id WHERE CHARINDEX(@script, s.command) > 0' @{ '@script' = $script })
  if ($users) { "kept the script in ${InstallDir}: still used by $($users -join ', ')" }
  else {
    Remove-Item -LiteralPath $script -Force -ErrorAction SilentlyContinue
    "removed the script in $InstallDir; the imports in the output folder are kept"
  }
  return
}

# ---- install: check everything first, so a failed check changes nothing ----
$missing = @()
if (-not $Projects) { $missing += '-Projects (e.g. -Projects ''Sales\Nightly_*'')' }
if (-not $RunAs) { $missing += '-RunAs (Get-Credential DOMAIN\svc_ddextract)' }
if ($missing) { throw "missing required parameter(s): $($missing -join ', '). nothing was changed." }
if ($Site -and $IntakeUrl) { throw 'pass -Site or -IntakeUrl, not both. nothing was changed.' }
if (($Site -or $IntakeUrl) -and -not (Test-Path -LiteralPath $ApiKeyFile -PathType Leaf)) {
  throw "uploading needs the api key in $ApiKeyFile (or pass -ApiKeyFile): create it first, see readme.md. nothing was changed."
}
if ($Overrides -and -not (Test-Path -LiteralPath $Overrides -PathType Leaf)) { throw "overrides file $Overrides does not exist. nothing was changed." }
$login = $RunAs.UserName
if ($login -notmatch '\\') { throw "-RunAs must be DOMAIN\user or COMPUTER\user, got '$login'. nothing was changed." }
$patterns = @($Projects | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim('"', "'") } | Where-Object { $_ })
foreach ($p in $patterns) { if ($p -notmatch '^[^\\]+\\[^\\]+$') { throw "project pattern '$p' is not <folder>\<project>. nothing was changed." } }
$folderPatterns = @($patterns | ForEach-Object { ($_ -split '\\')[0] } | Sort-Object -Unique)
$folders = @((Invoke-Sql SSISDB 'SELECT folder_id, name FROM catalog.folders').Rows | Where-Object { $f = $_.name; @($folderPatterns | Where-Object { $f -like $_ }).Count })
if (-not $folders) { throw "no ssis catalog folder matches $($folderPatterns -join ', '). nothing was changed." }

# rebinding a credential or proxy that other jobs use would silently change who those jobs run as
$credentialIdentity = @(Get-Names (Invoke-Sql master 'SELECT credential_identity FROM sys.credentials WHERE name = @cred' @{ '@cred' = $CredentialName }) 'credential_identity') | Select-Object -First 1
if ($credentialIdentity -and $credentialIdentity -ne $login) {
  $users = Get-Names (Invoke-Sql msdb 'SELECT DISTINCT j.name FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id JOIN dbo.sysproxies p ON p.proxy_id = s.proxy_id JOIN sys.credentials c ON c.credential_id = p.credential_id WHERE c.name = @cred AND j.name <> @job' @{ '@cred' = $CredentialName; '@job' = $JobName })
  if ($users) { throw "credential '$CredentialName' is for $credentialIdentity and used by $($users -join ', '); pass another -CredentialName. nothing was changed." }
}
$proxyCredential = @(Get-Names (Invoke-Sql msdb 'SELECT c.name FROM dbo.sysproxies p JOIN sys.credentials c ON c.credential_id = p.credential_id WHERE p.name = @proxy' @{ '@proxy' = $ProxyName })) | Select-Object -First 1
$previousLogin = if ($proxyCredential) { @(Get-Names (Invoke-Sql master 'SELECT credential_identity FROM sys.credentials WHERE name = @cred' @{ '@cred' = $proxyCredential }) 'credential_identity') | Select-Object -First 1 } else { $null }
if ($proxyCredential -and $proxyCredential -ne $CredentialName) {
  $users = Get-ProxyUsers $ProxyName
  if ($users) { throw "proxy '$ProxyName' runs as credential '$proxyCredential' for $($users -join ', '); pass another -ProxyName or -CredentialName '$proxyCredential'. nothing was changed." }
}

# files: the fetcher readable by the account, outroot writable, key file readable by the account only
New-Item -ItemType Directory -Force $InstallDir, $OutRoot | Out-Null
$src = Join-Path $PSScriptRoot 'dd-ssis-extract.ps1'
$dst = Join-Path $InstallDir 'dd-ssis-extract.ps1'
if ((Resolve-Path $src).Path -ne [IO.Path]::GetFullPath($dst)) { Copy-Item -LiteralPath $src -Destination $dst -Force }
icacls $InstallDir /grant "${login}:(OI)(CI)RX" | Out-Null
icacls $OutRoot /grant "${login}:(OI)(CI)M" | Out-Null
if ($Site -or $IntakeUrl) {
  icacls $ApiKeyFile /inheritance:r /grant:r "${login}:R" 'NT AUTHORITY\SYSTEM:F' 'BUILTIN\Administrators:F' | Out-Null
}

# minimal grants: read the selected folders' projects, parameters and environments (folder read + read_objects),
# the executions (ssis_logreader) and the agent jobs and history (sqlagentreaderrole). only what is created here is
# recorded as owned.
$account = Read-State account $login
if (-not ((Invoke-Sql master 'SELECT SUSER_ID(@login) AS id' @{ '@login' = $login }).Rows[0].id -is [int])) {
  Invoke-Sql master 'DECLARE @q sysname = QUOTENAME(@login); EXEC (N''CREATE LOGIN '' + @q + N'' FROM WINDOWS'')' @{ '@login' = $login } | Out-Null
  $account.created += 'login'
}
foreach ($db in 'SSISDB', 'msdb') {
  $role = if ($db -eq 'SSISDB') { 'ssis_logreader' } else { 'SQLAgentReaderRole' }
  if (-not ((Invoke-Sql $db 'SELECT DATABASE_PRINCIPAL_ID(@login) AS id' @{ '@login' = $login }).Rows[0].id -is [int])) {
    Invoke-Sql $db 'DECLARE @q sysname = QUOTENAME(@login); EXEC (N''CREATE USER '' + @q + N'' FOR LOGIN '' + @q)' @{ '@login' = $login } | Out-Null
    $account.created += "user:$db"
  }
  if ((Invoke-Sql $db 'SELECT IS_ROLEMEMBER(@role, @login) AS m' @{ '@role' = $role; '@login' = $login }).Rows[0].m -ne 1) {
    Invoke-Sql $db "DECLARE @q sysname = QUOTENAME(@login); EXEC (N'ALTER ROLE [$role] ADD MEMBER ' + @q)" @{ '@login' = $login } | Out-Null
    $account.created += "role:$db|$role"
  }
}
foreach ($folder in $folders) {
  foreach ($permission in 1, 101) {
    $has = (Invoke-Sql SSISDB 'SELECT COUNT(*) AS n FROM catalog.explicit_object_permissions WHERE object_type = 1 AND object_id = @f AND principal_id = DATABASE_PRINCIPAL_ID(@login) AND permission_type = @p' @{ '@f' = [long]$folder.folder_id; '@login' = $login; '@p' = $permission }).Rows[0].n
    if ($has) { continue }
    Invoke-Sql SSISDB 'DECLARE @u int = DATABASE_PRINCIPAL_ID(@login); EXEC catalog.grant_permission @object_type = 1, @object_id = @f, @principal_id = @u, @permission_type = @p' @{ '@f' = [long]$folder.folder_id; '@login' = $login; '@p' = $permission } | Out-Null
    $account.created += "folder:$($folder.name)|$permission"
  }
}
Save-State account $login $account
"granted $login read on ssis folder(s) $(($folders | ForEach-Object { $_.name }) -join ', ')"

# credential + proxy for cmdexec. the secret only travels as a sql parameter; the credential is re-set on every run, so
# a changed password is picked up. the proxy is (re)bound to the credential and enabled.
$credential = Read-State credential $CredentialName
if (-not $credentialIdentity) { $credential.created += 'credential' }
Invoke-Sql master @'
DECLARE @verb nvarchar(10) = CASE WHEN EXISTS (SELECT 1 FROM sys.credentials WHERE name = @cred) THEN N'ALTER' ELSE N'CREATE' END;
DECLARE @s nvarchar(max) = @verb + N' CREDENTIAL ' + QUOTENAME(@cred) + N' WITH IDENTITY = ' + QUOTENAME(@login, '''') + N', SECRET = ' + QUOTENAME(@secret, '''');
EXEC (@s);
'@ @{ '@cred' = $CredentialName; '@login' = $login; '@secret' = $RunAs.GetNetworkCredential().Password } | Out-Null
Save-State credential $CredentialName $credential
$proxyState = Read-State proxy $ProxyName
if (-not $proxyCredential) {
  Invoke-Sql msdb 'EXEC dbo.sp_add_proxy @proxy_name = @proxy, @credential_name = @cred, @enabled = 1, @description = N''dd-ssis-extract fetcher''' @{ '@proxy' = $ProxyName; '@cred' = $CredentialName } | Out-Null
  $proxyState.created += 'proxy'
} elseif ($proxyCredential -ne $CredentialName -or -not (Invoke-Sql msdb 'SELECT enabled FROM dbo.sysproxies WHERE name = @proxy' @{ '@proxy' = $ProxyName }).Rows[0].enabled) {
  Invoke-Sql msdb 'EXEC dbo.sp_update_proxy @proxy_name = @proxy, @credential_name = @cred, @enabled = 1' @{ '@proxy' = $ProxyName; '@cred' = $CredentialName } | Out-Null
  "rebound proxy '$ProxyName' to credential '$CredentialName'"
  # the credential it was bound to: drop it if this installer created it and nothing else uses it now
  if ($proxyCredential -and $proxyCredential -ne $CredentialName -and (Read-State credential $proxyCredential).created -contains 'credential' -and
      -not (Get-Names (Invoke-Sql msdb 'SELECT p.name FROM dbo.sysproxies p JOIN sys.credentials c ON c.credential_id = p.credential_id WHERE c.name = @cred' @{ '@cred' = $proxyCredential }))) {
    Invoke-Sql master 'DECLARE @q sysname = QUOTENAME(@cred); EXEC (N''DROP CREDENTIAL '' + @q)' @{ '@cred' = $proxyCredential } | Out-Null
    Remove-State credential $proxyCredential
    "removed the old credential '$proxyCredential'"
  }
}
if (-not (Invoke-Sql msdb 'SELECT COUNT(*) AS n FROM dbo.sysproxysubsystem ps JOIN dbo.sysproxies p ON p.proxy_id = ps.proxy_id JOIN dbo.syssubsystems s ON s.subsystem_id = ps.subsystem_id WHERE p.name = @proxy AND s.subsystem = N''CmdExec''' @{ '@proxy' = $ProxyName }).Rows[0].n) {
  Invoke-Sql msdb 'EXEC dbo.sp_grant_proxy_to_subsystem @proxy_name = @proxy, @subsystem_name = N''CmdExec''' @{ '@proxy' = $ProxyName } | Out-Null
  $proxyState.created += 'subsystem'
}
Save-State proxy $ProxyName $proxyState

# the job: one cmdexec step, the key only by file. an existing job keeps its history: its step and schedule are
# updated in place.
$server = if ($SqlInstance -in '.', '(local)', 'localhost') { [Net.Dns]::GetHostEntry('').HostName } else { $SqlInstance }
$command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$InstallDir\dd-ssis-extract.ps1`" -Projects `"$($patterns -join ',')`" -SqlServer `"$server`" -OutRoot `"$OutRoot`" -HistoryDays $HistoryDays"
if ($Site) { $command += " -Site $Site -ApiKeyFile `"$ApiKeyFile`"" }
if ($IntakeUrl) { $command += " -IntakeUrl `"$IntakeUrl`" -ApiKeyFile `"$ApiKeyFile`"" }
if ($Overrides) { $command += " -Overrides `"$Overrides`"" }
if ($HttpProxy) { $command += " -Proxy `"$HttpProxy`"" }
$start = [int]($StartTime.Replace(':', '')) * 100
$subday = if ($EveryHours -eq 24) { 1 } else { 8 }
$interval = if ($EveryHours -eq 24) { 0 } else { $EveryHours }
$schedule = if ($EveryHours -eq 24) { "daily at $StartTime" } else { "every $EveryHours h from $StartTime" }
Invoke-Sql msdb @'
IF NOT EXISTS (SELECT 1 FROM dbo.sysjobs WHERE name = @job)
BEGIN
  EXEC dbo.sp_add_job @job_name = @job, @description = N'Uploads SSIS catalog metadata and run history to Datadog Data Observability (dd-ssis-extract).';
  EXEC dbo.sp_add_jobstep @job_name = @job, @step_name = N'fetch', @subsystem = N'CmdExec', @command = @command, @proxy_name = @proxy, @output_file_name = @log;
  EXEC dbo.sp_add_jobserver @job_name = @job;
END
ELSE IF NOT EXISTS (SELECT 1 FROM dbo.sysjobsteps s JOIN dbo.sysjobs j ON j.job_id = s.job_id JOIN dbo.sysproxies p ON p.proxy_id = s.proxy_id
                    WHERE j.name = @job AND s.step_id = 1 AND s.command = @command AND p.name = @proxy AND s.output_file_name = @log)
  EXEC dbo.sp_update_jobstep @job_name = @job, @step_id = 1, @command = @command, @proxy_name = @proxy, @output_file_name = @log;
DECLARE @sid int = (SELECT TOP 1 s.schedule_id FROM dbo.sysjobschedules js JOIN dbo.sysschedules s ON s.schedule_id = js.schedule_id JOIN dbo.sysjobs j ON j.job_id = js.job_id WHERE j.name = @job);
IF @sid IS NULL
  EXEC dbo.sp_add_jobschedule @job_name = @job, @name = @schedule, @freq_type = 4, @freq_interval = 1, @freq_subday_type = @subday, @freq_subday_interval = @interval, @active_start_time = @start;
ELSE IF NOT EXISTS (SELECT 1 FROM dbo.sysschedules WHERE schedule_id = @sid AND name = @schedule AND freq_type = 4 AND freq_interval = 1
                    AND freq_subday_type = @subday AND freq_subday_interval = @interval AND active_start_time = @start)
  EXEC dbo.sp_update_schedule @schedule_id = @sid, @new_name = @schedule, @freq_type = 4, @freq_interval = 1, @freq_subday_type = @subday, @freq_subday_interval = @interval, @active_start_time = @start;
'@ @{ '@job' = $JobName; '@command' = $command; '@proxy' = $ProxyName; '@log' = (Join-Path $OutRoot 'last-run.log'); '@schedule' = $schedule; '@subday' = $subday; '@interval' = $interval; '@start' = $start } | Out-Null
"job '$JobName': $schedule, runs as $login through proxy '$ProxyName'"
# the accounts this job's proxy and credential ran as before, if the reinstall changed them
if ($previousLogin -and $previousLogin -ne $login) { Remove-AccountGrants $previousLogin }
if ($credentialIdentity -and $credentialIdentity -ne $login -and $credentialIdentity -ne $previousLogin) { Remove-AccountGrants $credentialIdentity }
if ($StartNow) {
  Invoke-Sql msdb 'EXEC dbo.sp_start_job @job_name = @job' @{ '@job' = $JobName } | Out-Null
  "started '$JobName'; its output goes to $(Join-Path $OutRoot 'last-run.log')"
}
