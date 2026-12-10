# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026-Present Datadog, Inc.

# fetch-only ssis extractor (contract §1, kind=ssis): dumps the ssisdb catalog, the deployed projects, run history
# and sql server agent jobs of the selected projects (-projects, required) into an import zip, then uploads it unless
# only -outroot is given (contract §2, upload api v1). it does no interpretation; the only transformations are
# redactions of secrets, listed in the manifest.
# runs on windows powershell 5.1 (a SQL Server Agent cmdexec step) and powershell 7.
param(
  [string[]]$Projects,
  [string]$OutRoot = 'C:\dd-export',
  [string]$SqlServer = [Net.Dns]::GetHostEntry('').HostName,
  [int]$HistoryDays = 7,
  [string]$Overrides,
  [string]$Site,
  [string]$IntakeUrl,
  [string]$ApiKey,
  [string]$ApiKeyFile,
  [string]$Proxy
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
[Net.ServicePointManager]::Expect100Continue = $false

$ExtractorVersion = '0.6.1'

# the intake's body cap: an import over it is refused before uploading. raise it here and in the intake together.
$MaxImportBytes = 32MB
$Utf8 = New-Object Text.UTF8Encoding $false

# secrets never leave the host: values of parameters/variables flagged sensitive, password and api key values in
# SQL Server Agent command lines, job history messages and ssis event messages (which echo command output and
# connection strings)
# a quoted value is matched whole, ; included: "..." and '...' with doubled quotes inside, and \"...\" as dtexec
# arguments in job step commands escape them
$SecretPattern = '(?i)\b(password|pwd|[a-z_]*api_?key)(\s*=\s*)("(?:""|[^"])*"|\\"(?:(?!\\").)*\\"|''(?:''''|[^''])*''|[^;"]*)'
$ApiKeyArgPattern = '(?i)(-ApiKey[\s:]+)("[^"]*"|''[^'']*''|\S+)'
$Redactions = @(
  'rows with sensitive = 1: every *value column is set to null'
  "SQL Server Agent job step commands, job history messages and SSIS event messages: $SecretPattern replaced with <name>=<redacted>"
  "SQL Server Agent job step commands, job history messages and SSIS event messages: $ApiKeyArgPattern replaced with -ApiKey <redacted>"
)

# the ssis catalog.event_messages caps: per execution, then per import
$EventMessagesPerOperation = 50
$EventMessagesTotal = 5000

# principals whose read access makes an api key file unsafe: Everyone, Anonymous, Authenticated Users, Users, Guests
# and any domain's Domain Users
$BroadReaders = '^(S-1-1-0|S-1-5-7|S-1-5-11|S-1-5-32-545|S-1-5-32-546|S-1-5-21-.+-513)$'

function Protect-Text([string]$Text) {
  if (-not $Text) { return $Text }
  ($Text -replace $SecretPattern, '$1$2<redacted>') -replace $ApiKeyArgPattern, '$1<redacted>'
}

# one path segment from a catalog name, reversibly (contract §1 segment encoding): %XX for the bytes of
# \ / : * ? " < > | % and control characters, for every dot of an all-dots name, for a trailing dot or space (ntfs
# drops them) and for the first letter of a windows device name
function ConvertTo-PathSegment([string]$Name) {
  $sb = New-Object Text.StringBuilder
  foreach ($ch in $Name.ToCharArray()) {
    if ('\/:*?"<>|%'.IndexOf($ch) -ge 0 -or [int]$ch -lt 0x20 -or [int]$ch -eq 0x7f) { [void]$sb.AppendFormat('%{0:X2}', [int]$ch) } else { [void]$sb.Append($ch) }
  }
  $seg = $sb.ToString()
  if ($seg -match '^\.+$') { return $seg.Replace('.', '%2E') }
  if ($seg -match '[. ]$') { $seg = $seg.Substring(0, $seg.Length - 1) + ('%{0:X2}' -f [int]$seg[-1]) }
  if ($seg -match '^(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)') { $seg = ('%{0:X2}' -f [int]$seg[0]) + $seg.Substring(1) }
  $seg
}

function Format-Utc([DateTime]$At) { $At.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function New-Import([string]$OutRoot, [Collections.IDictionary]$Source, [int]$HistoryDays) {
  $started = [DateTime]::UtcNow
  $runId = '{0}-{1}' -f $started.ToString('yyyyMMddTHHmmssZ'), [Guid]::NewGuid().ToString('N').Substring(0, 8)
  $staging = (New-Item -ItemType Directory -Force (Join-Path $OutRoot ".ssis-$runId.partial")).FullName
  [pscustomobject]@{
    RunId = $runId
    Source = $Source
    Started = $started
    HistoryFrom = $started.AddDays(-$HistoryDays)
    Staging = $staging
    Errors = New-Object Collections.ArrayList
    Notes = New-Object Collections.ArrayList
    Selection = $null
  }
}

# never overwrites: two sources mapping to one path are an error, not a silent loss
function Get-StagingPath($Import, [string]$Path) {
  $full = [IO.Path]::Combine($Import.Staging, $Path.Replace('/', [IO.Path]::DirectorySeparatorChar))
  if ([IO.File]::Exists($full)) { throw "$Path was already written in this import" }
  [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($full))
  $full
}

function Add-ImportError($Import, [string]$Source, [string]$Message) {
  [void]$Import.Errors.Add([ordered]@{ source = $Source; message = $Message })
}

# what the import left out on purpose (a cap, say): recorded in the manifest like an error, but not a failure
function Add-ImportNote($Import, [string]$Source, [string]$Message) {
  [void]$Import.Notes.Add([ordered]@{ source = $Source; message = $Message })
}

function Save-ImportJson($Import, $Rows, [string]$Path) {
  [IO.File]::WriteAllText((Get-StagingPath $Import $Path), (ConvertTo-Json -InputObject @($Rows) -Depth 6), $Utf8)
}

function Save-ImportText($Import, [string]$Text, [string]$Path) {
  [IO.File]::WriteAllText((Get-StagingPath $Import $Path), $Text, $Utf8)
}

function Save-ImportBytes($Import, [byte[]]$Bytes, [string]$Path) {
  [IO.File]::WriteAllBytes((Get-StagingPath $Import $Path), $Bytes)
}

function ConvertTo-PlainValue($Value) {
  if ($Value -is [DBNull] -or $null -eq $Value) { return $null }
  if ($Value -is [DateTime]) { return $Value.ToString('o') }
  if ($Value -is [DateTimeOffset]) { return $Value.ToString('o') }
  if ($Value -is [byte[]]) { return [Convert]::ToBase64String($Value) }
  if ($Value -is [Guid]) { return $Value.ToString() }
  $Value
}

# one ordered dictionary per row; rows flagged sensitive lose every *value column
function ConvertTo-Rows([Data.DataTable]$Table) {
  , @(foreach ($row in $Table.Rows) {
    $o = [ordered]@{}
    foreach ($col in $Table.Columns) { $o[$col.ColumnName] = ConvertTo-PlainValue $row[$col] }
    if ($o.Contains('sensitive') -and $o['sensitive']) {
      foreach ($k in @($o.Keys)) { if ($k -match '(^|_)value$') { $o[$k] = $null } }
    }
    $o
  })
}

function Invoke-SqlRows {
  param(
    [Parameter(Mandatory)][string]$Server,
    [Parameter(Mandatory)][string]$Database,
    [Parameter(Mandatory)][string]$Text,
    [switch]$Procedure,
    [Collections.IDictionary]$Parameters = @{}
  )
  $c = New-Object Data.SqlClient.SqlConnection "Data Source=$Server;Initial Catalog=$Database;Integrated Security=SSPI;Application Name=dd-ssis-extract;"
  try {
    $cmd = $c.CreateCommand()
    $cmd.CommandText = $Text
    $cmd.CommandTimeout = 600
    if ($Procedure) { $cmd.CommandType = 'StoredProcedure' }
    foreach ($k in $Parameters.Keys) { [void]$cmd.Parameters.AddWithValue($k, $Parameters[$k]) }
    $t = New-Object Data.DataTable
    [void](New-Object Data.SqlClient.SqlDataAdapter $cmd).Fill($t)
    ConvertTo-Rows $t
  } finally { $c.Close() }
}

function Export-Sql {
  param($Import, [string]$Server, [string]$Database, [string]$Text, [string]$Path, [Collections.IDictionary]$Parameters = @{})
  try { Save-ImportJson $Import (Invoke-SqlRows -Server $Server -Database $Database -Text $Text -Parameters $Parameters) $Path }
  catch { Add-ImportError $Import ($Path -replace '\.json$') $_.Exception.Message }
}

# the error, task failed and warning rows of ssis catalog.event_messages (what ssms shows under an execution's
# messages) for the executions the $Executions subquery returns. per execution the first $EventMessagesPerOperation:
# errors and task failures before warnings, oldest first; per import at most $EventMessagesTotal, every execution's
# first messages before any execution's later ones, newest executions first. dd_rank, dd_operation_rows and dd_rows
# only carry what the caps dropped to Select-EventMessageRows.
function Export-SsisEventMessages($Import, [string]$Server, [string]$Executions, [Collections.IDictionary]$Parameters = @{}) {
  try {
    $rows = Invoke-SqlRows -Server $Server -Database SSISDB -Parameters $Parameters -Text @"
WITH m AS (
  SELECT em.*,
    ROW_NUMBER() OVER (PARTITION BY em.operation_id ORDER BY CASE WHEN em.message_type = 110 THEN 1 ELSE 0 END, em.message_time, em.event_message_id) AS dd_rank,
    COUNT(*) OVER (PARTITION BY em.operation_id) AS dd_operation_rows
  FROM catalog.event_messages em
  WHERE em.message_type IN (120, 110, 130) AND em.operation_id IN ($Executions)
), k AS (SELECT *, COUNT(*) OVER () AS dd_rows FROM m WHERE dd_rank <= $EventMessagesPerOperation)
SELECT TOP ($EventMessagesTotal) * FROM k ORDER BY dd_rank, operation_id DESC
"@
    $r = Select-EventMessageRows $rows
    Save-ImportJson $Import $r.Rows 'ssis/catalog.event_messages.json'
    foreach ($n in $r.Notes) { Add-ImportNote $Import 'ssis/catalog.event_messages' $n }
  } catch { Add-ImportError $Import 'ssis/catalog.event_messages' $_.Exception.Message }
}

# the event message rows as Export-SsisEventMessages' query returns them, ordered by execution and rank, with
# secrets redacted in message and without the dd_* columns; and a note for each cap that dropped rows
function Select-EventMessageRows($Rows) {
  $Rows = @($Rows | Sort-Object { [long]$_['operation_id'] }, { [long]$_['dd_rank'] })
  $notes = @()
  $over = @($Rows | Where-Object { [long]$_['dd_operation_rows'] -gt $EventMessagesPerOperation } | ForEach-Object { "$($_['operation_id']) ($($_['dd_operation_rows']))" } | Select-Object -Unique)
  if ($over) {
    $notes += "$($over.Count) executions had more than $EventMessagesPerOperation error, task failed and warning messages; kept the first $EventMessagesPerOperation of each (errors and task failures, then warnings, oldest first). operation_id (messages): $($over -join ', ')"
  }
  if ($Rows -and [long]$Rows[0]['dd_rows'] -gt $Rows.Count) {
    $notes += "kept $($Rows.Count) of $($Rows[0]['dd_rows']) messages, the cap of $EventMessagesTotal per import: every execution's first messages before any execution's later ones, newest executions first"
  }
  foreach ($r in $Rows) {
    foreach ($k in 'dd_rank', 'dd_operation_rows', 'dd_rows') { $r.Remove($k) }
    if ($r.Contains('message')) { $r['message'] = Protect-Text $r['message'] }
  }
  [pscustomobject]@{ Rows = $Rows; Notes = $notes }
}

# sql server identity, so the worker can name the instance the way the Datadog Agent does, and the server's utc
# offset at fetch time, which turns SQL Server Agent run_date/run_time (server-local) into utc
function Export-ServerProperties($Import, [string]$Server) {
  try {
    $rows = Invoke-SqlRows -Server $Server -Database master -Text @'
SELECT CONVERT(nvarchar(256), SERVERPROPERTY('ServerName')) AS server_name,
       CONVERT(nvarchar(256), SERVERPROPERTY('MachineName')) AS machine_name,
       CONVERT(nvarchar(256), SERVERPROPERTY('InstanceName')) AS instance_name,
       CONVERT(nvarchar(256), SERVERPROPERTY('ComputerNamePhysicalNetBIOS')) AS computer_name_physical_netbios,
       CONVERT(nvarchar(128), SERVERPROPERTY('ProductVersion')) AS product_version,
       CONVERT(nvarchar(128), SERVERPROPERTY('Edition')) AS edition,
       DEFAULT_DOMAIN() AS default_domain,
       DATEDIFF(minute, GETUTCDATE(), GETDATE()) AS utc_offset_minutes
'@
    Save-ImportJson $Import $rows 'ssis/sqlserver/server_properties.json'
  } catch { Add-ImportError $Import 'ssis/sqlserver/server_properties' $_.Exception.Message }
}

# a list parameter as powershell.exe -file passes it ("a,b" arrives as one string, and quotes are not removed in a
# cmdexec step): split on commas, trimmed, without surrounding quotes
function Split-List([string[]]$Values) {
  @($Values | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().Trim("'", '"').Trim() } | Where-Object { $_ })
}

# the names any -like pattern matches (case-insensitive wildcards), and the patterns that match none of them
function Select-ByPattern([string[]]$Names, [string[]]$Patterns) {
  $selected = @($Names | Where-Object { $n = $_; @($Patterns | Where-Object { $n -like $_ }).Count -gt 0 })
  $unmatched = @($Patterns | Where-Object { $p = $_; @($Names | Where-Object { $_ -like $p }).Count -eq 0 })
  [pscustomobject]@{ Selected = $selected; Unmatched = $unmatched }
}

# the <folder>\<project> an ssis job step runs from the catalog: /isserver "\"\ssisdb\<folder>\<project>\<package>.dtsx\""
function Get-StepSsisProject([string]$Command) {
  if ($Command -match '(?i)\\SSISDB\\(?<folder>[^\\"]+)\\(?<project>[^\\"]+)\\') { "$($Matches.folder)\$($Matches.project)" }
}

# the sql server agent rows of the jobs that have a step the keepstep predicate accepts: those jobs, all their steps,
# schedules and history
function Select-SqlAgentRows($Jobs, $Steps, $Schedules, $History, [scriptblock]$KeepStep) {
  $ids = @($Steps | Where-Object { & $KeepStep $_ } | ForEach-Object { ([string]$_['job_id']).ToLower() } | Select-Object -Unique)
  $keep = { param($row) $ids -contains ([string]$row['job_id']).ToLower() }
  [pscustomobject]@{
    Jobs = @($Jobs | Where-Object { & $keep $_ })
    Steps = @($Steps | Where-Object { & $keep $_ })
    Schedules = @($Schedules | Where-Object { & $keep $_ })
    History = @(if ($null -ne $History) { $History | Where-Object { & $keep $_ } })
  }
}

# sql server agent: the jobs with a step the keepstep predicate accepts (the selection), every step of every
# subsystem of those jobs, their schedules and history; step commands carry runtime overrides
function Export-SqlAgent($Import, [string]$Server, [scriptblock]$KeepStep) {
  $dir = 'ssis/sqlagent'
  try { $jobs = Invoke-SqlRows -Server $Server -Database msdb -Text 'dbo.sp_help_job' -Procedure }
  catch { Add-ImportError $Import "$dir/jobs" $_.Exception.Message; return }
  $steps = New-Object Collections.ArrayList
  $schedules = New-Object Collections.ArrayList
  foreach ($j in $jobs) {
    try {
      foreach ($s in (Invoke-SqlRows -Server $Server -Database msdb -Text 'dbo.sp_help_jobstep' -Procedure -Parameters @{ '@job_id' = [Guid]$j.job_id })) {
        $s.Insert(0, 'job_id', $j.job_id)
        $s['command'] = Protect-Text $s['command']
        [void]$steps.Add($s)
      }
      foreach ($s in (Invoke-SqlRows -Server $Server -Database msdb -Text 'dbo.sp_help_jobschedule' -Procedure -Parameters @{ '@job_id' = [Guid]$j.job_id })) {
        $s.Insert(0, 'job_id', $j.job_id)
        [void]$schedules.Add($s)
      }
    } catch { Add-ImportError $Import "$dir/job $($j.name)" $_.Exception.Message }
  }
  # sp_help_jobhistory filters run_date and run_time independently, so only whole (server-local) days are
  # filterable: the file covers every day the window touches
  try {
    $history = Invoke-SqlRows -Server $Server -Database msdb -Text 'dbo.sp_help_jobhistory' -Procedure -Parameters @{
      '@start_run_date' = [int]$Import.HistoryFrom.ToLocalTime().ToString('yyyyMMdd')
      '@end_run_date' = [int]$Import.Started.ToLocalTime().ToString('yyyyMMdd')
      '@mode' = 'FULL'
    }
    foreach ($h in $history) { $h['message'] = Protect-Text $h['message'] }
  } catch { Add-ImportError $Import "$dir/job_history" $_.Exception.Message; $history = $null }
  $rows = Select-SqlAgentRows $jobs $steps $schedules $history $KeepStep
  Save-ImportJson $Import $rows.Jobs "$dir/jobs.json"
  Save-ImportJson $Import $rows.Steps "$dir/job_steps.json"
  Save-ImportJson $Import $rows.Schedules "$dir/job_schedules.json"
  if ($null -ne $history) { Save-ImportJson $Import $rows.History "$dir/job_history.json" }
}

function Add-Overrides($Import, [string]$Path) {
  try { Save-ImportText $Import ([IO.File]::ReadAllText($Path) | ConvertFrom-Json | ConvertTo-Json -Depth 10) 'ssis/overrides.json' }
  catch { Add-ImportError $Import 'overrides' $_.Exception.Message }
}

function Get-FileSha256Hex([string]$Path) {
  $sha = [Security.Cryptography.SHA256]::Create()
  $f = [IO.File]::OpenRead($Path)
  try { -join ($sha.ComputeHash($f) | ForEach-Object { $_.ToString('x2') }) } finally { $f.Dispose(); $sha.Dispose() }
}

# the files below a directory as (posix path relative to it, full path), built from entry names rather than by
# cutting a prefix off full paths: a root spelled differently (an 8.3 short name such as DDEXTR~1, a symlink) can't
# shift the relative paths
function Get-RelativeFiles([IO.DirectoryInfo]$Dir, [string]$Prefix = '') {
  foreach ($f in $Dir.GetFiles()) { [pscustomobject]@{ Path = $Prefix + $f.Name; FullName = $f.FullName; Length = $f.Length } }
  foreach ($d in $Dir.GetDirectories()) { Get-RelativeFiles $d "$Prefix$($d.Name)/" }
}

# writes manifest.json last, zips the staging folder (posix entry names, manifest as the last entry) into
# <OutRoot>\ssis-<run_id>.zip and removes the staging folder. returns the zip path.
function Complete-Import($Import) {
  $listed = @(Get-RelativeFiles (New-Object IO.DirectoryInfo $Import.Staging) | Sort-Object Path)
  $manifest = [ordered]@{
    import_version = 1
    kind = 'ssis'
    origin = 'fetcher'
    extractor = [ordered]@{ name = 'dd-ssis-extract'; version = $ExtractorVersion }
    run_id = $Import.RunId
    source = $Import.Source
    started_at = Format-Utc $Import.Started
    finished_at = Format-Utc ([DateTime]::UtcNow)
    run_as = $(try { [Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { [Environment]::UserName })
    history_window = [ordered]@{ from = Format-Utc $Import.HistoryFrom; to = Format-Utc $Import.Started }
    redactions = $Redactions
    files = @($listed | ForEach-Object { [ordered]@{ path = $_.Path; bytes = $_.Length; sha256 = Get-FileSha256Hex $_.FullName } })
    errors = @($Import.Errors)
  }
  if ($Import.Notes.Count) { $manifest['notes'] = @($Import.Notes) }
  # what the fetcher was asked to extract (patterns) and what they resolved to, so the scope of an import is known
  if ($null -ne $Import.Selection) { $manifest['selection'] = $Import.Selection }
  $manifestJson = ConvertTo-Json -InputObject $manifest -Depth 6
  $zipPath = Join-Path (New-Object IO.DirectoryInfo $Import.Staging).Parent.FullName "ssis-$($Import.RunId).zip"
  $partial = "$zipPath.partial"
  $fs = [IO.File]::Open($partial, 'Create')
  try {
    $zip = New-Object IO.Compression.ZipArchive ($fs, [IO.Compression.ZipArchiveMode]::Create)
    try {
      foreach ($f in $listed) {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $f.Path, [IO.Compression.CompressionLevel]::Optimal)
      }
      $w = New-Object IO.StreamWriter ($zip.CreateEntry('manifest.json', [IO.Compression.CompressionLevel]::Optimal).Open(), $Utf8)
      try { $w.Write($manifestJson) } finally { $w.Dispose() }
    } finally { $zip.Dispose() }
  } finally { $fs.Dispose() }
  Move-Item $partial $zipPath
  Remove-Item -LiteralPath $Import.Staging -Recurse -Force
  $zipPath
}

function Read-ImportManifest([string]$ZipPath) {
  $zip = [IO.Compression.ZipFile]::OpenRead($ZipPath)
  try {
    $r = New-Object IO.StreamReader ($zip.GetEntry('manifest.json').Open(), $Utf8)
    try { $r.ReadToEnd() | ConvertFrom-Json } finally { $r.Dispose() }
  } finally { $zip.Dispose() }
}

# the api key must not travel in cleartext: https, or http only to this host (a local test intake)
function Test-IntakeUrl([string]$Url) {
  $uri = $null
  [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -and ($uri.Scheme -eq 'https' -or ($uri.Scheme -eq 'http' -and $uri.IsLoopback))
}

# one http call; returns status and body for any http status, throws on transport errors. the api key only
# travels in a header and is never part of a message. redirects are not followed, so the key never goes to another
# url; a 3xx comes back as a status like any other.
function Invoke-Intake {
  param([string]$Method, [string]$Url, [string]$ApiKey, [string]$Proxy, [byte[]]$Body, [string]$ContentType, [Collections.IDictionary]$Headers = @{})
  if (-not (Test-IntakeUrl $Url)) { throw "refusing to send the api key to ${Url}: the intake url must be https (http only to localhost)" }
  $req = [Net.HttpWebRequest][Net.WebRequest]::Create($Url)
  $req.AllowAutoRedirect = $false
  $req.Method = $Method
  $req.UserAgent = 'dd-ssis-extract'
  $req.Accept = 'application/json'
  $req.Timeout = 300000
  $req.ReadWriteTimeout = 300000
  $req.Headers.Add('DD-API-KEY', $ApiKey)
  foreach ($k in $Headers.Keys) { $req.Headers.Add($k, $Headers[$k]) }
  if ($Proxy) { $req.Proxy = New-Object Net.WebProxy $Proxy }
  if ($req.Proxy) { $req.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials }
  $req.ContentType = $ContentType
  $req.ContentLength = $Body.Length
  $s = $req.GetRequestStream()
  try { $s.Write($Body, 0, $Body.Length) } finally { $s.Dispose() }
  try { $resp = $req.GetResponse() }
  catch [Net.WebException] {
    $resp = $_.Exception.Response
    if (-not $resp) { throw }
  }
  try {
    $r = New-Object IO.StreamReader ($resp.GetResponseStream(), $Utf8)
    try { [pscustomobject]@{ Status = [int]$resp.StatusCode; Body = $r.ReadToEnd() } } finally { $r.Dispose() }
  } finally { $resp.Close() }
}

# retries transport errors, 429 and 5xx with exponential backoff; any other status is returned to the caller
function Invoke-IntakeRetry {
  param([Collections.IDictionary]$Call, [int]$MaxAttempts, [double]$RetryBaseSeconds)
  for ($attempt = 1; ; $attempt++) {
    $failure = $null
    try {
      $r = Invoke-Intake @Call
      if ($r.Status -ne 429 -and $r.Status -lt 500) { return $r }
      $failure = "http $($r.Status): $($r.Body)"
    } catch { $failure = $_.Exception.Message }
    if ($attempt -ge $MaxAttempts) { throw "$($Call.Method) $($Call.Url) failed after $attempt attempts: $failure" }
    Start-Sleep -Milliseconds ([int](1000 * [Math]::Min(60, $RetryBaseSeconds * [Math]::Pow(2, $attempt - 1)) * (1 + (Get-Random -Maximum 0.25))))
  }
}

function Assert-Status($Response, [int[]]$Expected, [string]$What) {
  if ($Expected -notcontains $Response.Status) { throw "${What}: http $($Response.Status): $($Response.Body.Trim())" }
}

# the api key in a file only the extraction account can read: a SQL Server Agent CmdExec step run through a proxy
# does not load the proxy account's user environment, so DD_API_KEY can only reach it machine-wide. the first line
# is the key. a file readable by broad groups is refused, and neither the key nor the file's content is ever shown.
function Read-ApiKeyFile([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "api key file $Path does not exist" }
  if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    $mode = (Get-Item -LiteralPath $Path).UnixMode
    if ($mode -match '^.{4}r|^.{7}r') { throw "api key file $Path is readable by group or others ($mode); chmod 600 it" }
  } else {
    foreach ($rule in (Get-Acl -LiteralPath $Path).Access) {
      if ($rule.AccessControlType -ne 'Allow' -or -not ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadData)) { continue }
      $sid = try { $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }
      if ($sid -match $BroadReaders) { throw "api key file $Path is readable by $($rule.IdentityReference); restrict it to the extraction account (see the README)" }
    }
  }
  $key = (Get-Content -LiteralPath $Path -TotalCount 1)
  if ($key) { $key = $key.Trim() }
  if (-not $key) { throw "api key file $Path is empty" }
  $key
}

# the import intake of a datadog site: datadoghq.com -> https://data-obs-intake.datadoghq.com (not api.<site>)
function Get-IntakeUrl([string]$Site) { 'https://data-obs-intake.' + $Site.Trim().TrimEnd('/') }

# one POST of the whole zip, described by DD-Import-* headers; the intake answers 202 with the import id, which is
# deterministic, so a retry after a lost answer re-sends the same zip and gets the same id. returns the import id and
# the http status.
function Send-Import {
  param(
    [Parameter(Mandatory)][string]$ZipPath,
    [Parameter(Mandatory)][string]$IntakeUrl,
    [Parameter(Mandatory)][string]$ApiKey,
    [string]$Proxy,
    [int]$MaxAttempts = 6,
    [double]$RetryBaseSeconds = 2
  )
  $m = Read-ImportManifest $ZipPath
  $url = $IntakeUrl.TrimEnd('/') + '/api/v1/data-observability/imports'
  $r = Invoke-IntakeRetry -MaxAttempts $MaxAttempts -RetryBaseSeconds $RetryBaseSeconds -Call @{
    Method = 'POST'; Url = $url; ApiKey = $ApiKey; Proxy = $Proxy; Body = [IO.File]::ReadAllBytes($ZipPath); ContentType = 'application/zip'
    Headers = [ordered]@{
      'DD-Import-Kind' = $m.kind
      'DD-Import-Origin' = $m.origin
      'DD-Import-Source-Id' = $m.source.id
      'DD-Import-Run-Id' = $m.run_id
      'DD-Import-SHA256' = Get-FileSha256Hex $ZipPath
    }
  }
  # a 404 means the url answers but is not the import intake (wrong host or port, or something else listening)
  if ($r.Status -eq 404) { throw "upload import: http 404 from $url, so it is not a Datadog import intake; use -Site (e.g. datadoghq.com) or check -IntakeUrl's host and port (e.g. https://data-obs-intake.datadoghq.com)" }
  Assert-Status $r 202 'upload import'
  [pscustomobject]@{ ImportId = ($r.Body | ConvertFrom-Json).import_id; Status = $r.Status }
}

# uploads every ssis-*.zip left in OutRoot (this run's and any earlier failed ones), oldest first, moving each to
# OutRoot\sent when done; sent imports older than KeepSentDays are deleted. a zip over the intake's size limit can
# never be uploaded, so it moves to OutRoot\rejected and is reported once instead of failing every later run.
# returns one result per zip.
function Send-PendingImports {
  param(
    [Parameter(Mandatory)][string]$OutRoot,
    [Parameter(Mandatory)][string]$IntakeUrl,
    [Parameter(Mandatory)][string]$ApiKey,
    [string]$Proxy,
    [int]$KeepSentDays = 7
  )
  $sent = Join-Path $OutRoot 'sent'
  New-Item -ItemType Directory -Force $sent | Out-Null
  foreach ($zip in (Get-ChildItem $OutRoot -File -Filter 'ssis-*.zip' | Sort-Object Name)) {
    try {
      if ($zip.Length -gt $MaxImportBytes) {
        $rejected = Join-Path $OutRoot 'rejected'
        New-Item -ItemType Directory -Force $rejected | Out-Null
        Move-Item $zip.FullName (Join-Path $rejected $zip.Name) -Force
        [pscustomobject]@{ Name = $zip.Name; ImportId = $null; Status = $null; Error = "$($zip.Length) bytes, over the intake's $MaxImportBytes byte limit; not uploaded, moved to $rejected (narrow -Projects or lower -HistoryDays)" }
        continue
      }
      $result = Send-Import -ZipPath $zip.FullName -IntakeUrl $IntakeUrl -ApiKey $ApiKey -Proxy $Proxy
      Move-Item $zip.FullName (Join-Path $sent $zip.Name) -Force
      [pscustomobject]@{ Name = $zip.Name; ImportId = $result.ImportId; Status = $result.Status; Error = $null }
    } catch { [pscustomobject]@{ Name = $zip.Name; ImportId = $null; Status = $null; Error = $_.Exception.Message } }
  }
  Get-ChildItem $sent -File -Filter 'ssis-*.zip' | Where-Object { $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-$KeepSentDays) } | Remove-Item -Force
}

# ---- the run ----
# powershell.exe -file passes "a,b" as one string
$Projects = Split-List $Projects
if (-not $Projects) {
  "usage: dd-ssis-extract.ps1 -Projects '<folder>\<project>'[,'<folder>\<project pattern>'...] [-Site datadoghq.com -ApiKeyFile <path>] ..."
  'error: -Projects is required: name the SSIS projects to extract (folder\project, -like wildcards); nothing was extracted or sent'
  exit 1
}
# -Site datadoghq.com uploads to that site's import intake; -IntakeUrl overrides it (e.g. a local fake)
if (-not $IntakeUrl -and $Site) { $IntakeUrl = Get-IntakeUrl $Site }
if ($IntakeUrl -and -not (Test-IntakeUrl $IntakeUrl)) {
  "error: -IntakeUrl $IntakeUrl must be https (http only to localhost); nothing was extracted or sent"
  exit 1
}
$b = New-Import $OutRoot ([ordered]@{ id = ($SqlServer -split '[\\,]')[0] }) $HistoryDays

[void](Export-ServerProperties $b $SqlServer)

# the selection: the catalog projects whose <folder>\<project> a -projects pattern matches
$selected = @()
try {
  $all = Invoke-SqlRows -Server $SqlServer -Database SSISDB -Text 'SELECT p.project_id, f.name AS folder, p.name AS project FROM catalog.projects p JOIN catalog.folders f ON f.folder_id = p.folder_id'
  $match = Select-ByPattern @($all | ForEach-Object { "$($_.folder)\$($_.project)" }) $Projects
  $selected = @($all | Where-Object { $match.Selected -contains "$($_.folder)\$($_.project)" })
  foreach ($p in $match.Unmatched) { Add-ImportError $b 'selection' "-Projects pattern '$p' matches no project" }
} catch { Add-ImportError $b 'selection' $_.Exception.Message }
$selectedNames = @($selected | ForEach-Object { "$($_.folder)\$($_.project)" })
$b.Selection = [ordered]@{ projects = [ordered]@{ patterns = $Projects; resolved = $selectedNames } }

# everything around the selection: its projects and their folders, the environments their references use (and
# those environments' folders), and their executions in the history window. ids are the catalog's own integers.
$ids = if ($selected) { (@($selected | ForEach-Object { [long]$_.project_id }) -join ',') } else { '-1' }
$envs = @"
SELECT e.environment_id FROM catalog.environments e
WHERE EXISTS (SELECT 1 FROM catalog.environment_references r JOIN catalog.projects p ON p.project_id = r.project_id
  WHERE r.project_id IN ($ids) AND r.environment_name = e.name
    AND ((r.reference_type = 'R' AND e.folder_id = p.folder_id)
      OR (r.reference_type = 'A' AND e.folder_id IN (SELECT folder_id FROM catalog.folders WHERE name = r.environment_folder_name))))
"@
$executions = @"
SELECT x.execution_id FROM catalog.executions x
WHERE x.created_time >= @from AND x.created_time < @to
  AND EXISTS (SELECT 1 FROM catalog.projects p JOIN catalog.folders f ON f.folder_id = p.folder_id
    WHERE p.project_id IN ($ids) AND p.name = x.project_name AND f.name = x.folder_name)
"@
$views = [ordered]@{
  folders = "folder_id IN (SELECT folder_id FROM catalog.projects WHERE project_id IN ($ids)) OR folder_id IN (SELECT folder_id FROM catalog.environments WHERE environment_id IN ($envs))"
  projects = "project_id IN ($ids)"
  packages = "project_id IN ($ids)"
  object_parameters = "project_id IN ($ids)"
  environment_references = "project_id IN ($ids)"
  environments = "environment_id IN ($envs)"
  environment_variables = "environment_id IN ($envs)"
}
foreach ($view in $views.Keys) {
  Export-Sql $b $SqlServer SSISDB "SELECT * FROM catalog.$view WHERE $($views[$view])" "ssis/catalog.$view.json"
}
$window = @{ '@from' = [DateTimeOffset]$b.HistoryFrom; '@to' = [DateTimeOffset]$b.Started }
Export-Sql $b $SqlServer SSISDB "SELECT * FROM catalog.executions WHERE execution_id IN ($executions)" 'ssis/catalog.executions.json' $window
Export-Sql $b $SqlServer SSISDB "SELECT * FROM catalog.executable_statistics WHERE execution_id IN ($executions)" 'ssis/catalog.executable_statistics.json' $window
Export-SsisEventMessages $b $SqlServer $executions $window

# every selected project exactly as stored: the version that runs
foreach ($p in $selected) {
  try {
    $c = New-Object Data.SqlClient.SqlConnection "Data Source=$SqlServer;Initial Catalog=SSISDB;Integrated Security=SSPI;Application Name=dd-ssis-extract;"
    try {
      $c.Open()
      $cmd = New-Object Data.SqlClient.SqlCommand ('catalog.get_project', $c)
      $cmd.CommandType = 'StoredProcedure'
      [void]$cmd.Parameters.AddWithValue('@folder_name', $p.folder)
      [void]$cmd.Parameters.AddWithValue('@project_name', $p.project)
      Save-ImportBytes $b ([byte[]]$cmd.ExecuteScalar()) "ssis/projects/$(ConvertTo-PathSegment $p.folder)/$(ConvertTo-PathSegment $p.project).ispac"
    } finally { $c.Close() }
  } catch { Add-ImportError $b "ssis/projects/$($p.folder)/$($p.project)" $_.Exception.Message }
}

# the sql server agent jobs with a step that runs a selected project from the catalog
Export-SqlAgent $b $SqlServer { param($step) $selectedNames -contains (Get-StepSsisProject $step['command']) }
if ($Overrides) { Add-Overrides $b $Overrides }
$zip = Complete-Import $b
"dd-ssis-extract $($b.RunId) -> $zip ($($b.Errors.Count) errors)"
$b.Errors | ForEach-Object { "error: $($_.source): $($_.message)" }
$b.Notes | ForEach-Object { "note: $($_.source): $($_.message)" }
$failed = $b.Errors.Count -gt 0
if ($IntakeUrl) {
  # -ApiKey first, then the key file (the SQL Server Agent setup, so one job's file always wins over a DD_API_KEY
  # the host happens to set), then DD_API_KEY
  if (-not $ApiKey -and $ApiKeyFile) {
    try { $ApiKey = Read-ApiKeyFile $ApiKeyFile } catch { "error: $($_.Exception.Message)"; exit 1 }
  }
  if (-not $ApiKey) { $ApiKey = $env:DD_API_KEY }
  if (-not $ApiKey) { 'error: uploading needs DD_API_KEY, -ApiKey or -ApiKeyFile'; exit 1 }
  foreach ($r in (Send-PendingImports -OutRoot $OutRoot -IntakeUrl $IntakeUrl -ApiKey $ApiKey -Proxy $Proxy)) {
    if ($r.Error) { "upload failed: $($r.Name): $($r.Error)"; $failed = $true } else { "uploaded $($r.Name) as import $($r.ImportId) (HTTP $($r.Status))" }
  }
}
if ($failed) { exit 1 }
