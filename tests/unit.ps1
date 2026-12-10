# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026-Present Datadog, Inc.

# unit checks for the pure parts of the scripts, runnable anywhere with pwsh: pwsh -NoProfile -File tests/unit.ps1
# the functions and variables are taken from the scripts' syntax trees, so nothing here runs against sql server.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot

function Import-Definitions([string]$Path, [string[]]$Functions, [string[]]$Variables) {
  $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
  foreach ($f in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $Functions -contains $n.Name }, $false)) { $f.Extent.Text }
  foreach ($a in $ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] -and $Variables -contains $_.Left.VariablePath.UserPath }) { $a.Extent.Text }
}
foreach ($definition in (Import-Definitions (Join-Path $root 'dd-ssis-extract.ps1') 'Protect-Text', 'Test-IntakeUrl', 'Select-SqlAgentRows' 'SecretPattern', 'ApiKeyArgPattern') +
  (Import-Definitions (Join-Path $root 'install-dd-ssis-extract.ps1') 'Resolve-FullPath' @())) {
  . ([scriptblock]::Create($definition))
}

$failures = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
  if ($Ok) { "ok   $Name" } else { "FAIL $Name $Detail"; $script:failures++ }
}

# each case: the text, the secret fragments that must be gone, and what must stay
$redactions = @(
  @{ text = 'Data Source=db;User ID=u;Password=abc;'; gone = 'abc'; kept = 'User ID=u;' }
  @{ text = 'Data Source=db;Password="a;b";User ID=u'; gone = 'a;b', ';b"'; kept = ';User ID=u' }
  @{ text = "Data Source=db;Pwd='p;q';Initial Catalog=c"; gone = 'p;q', "q'"; kept = ';Initial Catalog=c' }
  @{ text = "Server=s;Password='it''s;secret';x=1"; gone = 'it', 'secret'; kept = ';x=1' }
  @{ text = 'Server=s;Password="say ""hi;there""";x=1'; gone = 'say', 'there'; kept = ';x=1' }
  @{ text = '/CONNECTION "Orders";"\"Data Source=x;Password=p4ss;\""'; gone = 'p4ss'; kept = '/CONNECTION "Orders"' }
  @{ text = '/CONNECTION "y";"\"Server=h;Pwd=\"p;q\";Initial Catalog=c\""'; gone = 'p;q', 'q\"'; kept = ';Initial Catalog=c' }
  @{ text = 'powershell -File x.ps1 -ApiKey 0123456789abcdef -Site datadoghq.com'; gone = '0123456789abcdef'; kept = '-Site datadoghq.com' }
  @{ text = "run.ps1 -ApiKey:'0123456789abcdef'"; gone = '0123456789abcdef'; kept = 'run.ps1' }
  @{ text = 'set DD_API_KEY=0123456789abcdef&& run'; gone = '0123456789abcdef'; kept = 'set ' }
)
foreach ($c in $redactions) {
  $out = Protect-Text $c.text
  $leaks = @($c.gone | Where-Object { $out.Contains($_) })
  Check "redact: $($c.text)" ((-not $leaks) -and $out.Contains('<redacted>') -and $out.Contains($c.kept)) "-> $out"
}
Check 'redact: text without secrets is unchanged' ((Protect-Text 'Data Source=db;Initial Catalog=c') -eq 'Data Source=db;Initial Catalog=c')

foreach ($url in 'https://data-obs-intake.datadoghq.com', 'https://data-obs-intake.datadoghq.eu/', 'http://localhost:8080', 'http://127.0.0.1:9999/x') {
  Check "intake url allowed: $url" (Test-IntakeUrl $url)
}
foreach ($url in 'http://data-obs-intake.datadoghq.com', 'http://localhost.example.com', 'ftp://example.com', 'data-obs-intake.datadoghq.com', '') {
  Check "intake url refused: '$url'" (-not (Test-IntakeUrl $url))
}

$jobs = @([ordered]@{ job_id = 'A' }, [ordered]@{ job_id = 'B' })
$steps = @([ordered]@{ job_id = 'A'; keep = $true }, [ordered]@{ job_id = 'B'; keep = $false })
$history = @([ordered]@{ job_id = 'a' }, [ordered]@{ job_id = 'B' })
$rows = Select-SqlAgentRows $jobs $steps @() $history { param($s) $s['keep'] }
Check 'agent rows: history filtered to the kept jobs, case-insensitively' ($rows.History.Count -eq 1 -and $rows.History[0]['job_id'] -eq 'a' -and $rows.Jobs.Count -eq 1)
$rows = Select-SqlAgentRows $jobs $steps @() $null { param($s) $s['keep'] }
Check 'agent rows: unreadable history (null) gives no history rows' ($rows.History.Count -eq 0 -and $rows.Jobs.Count -eq 1)

Check 'path: relative path made absolute' ((Resolve-FullPath 'api_key') -eq (Join-Path (Get-Location).ProviderPath 'api_key'))
$absolute = Join-Path ([IO.Path]::GetTempPath()) 'dd-ssis-extract'
Check 'path: absolute path kept' ((Resolve-FullPath $absolute) -eq $absolute)
Check 'path: dot segments removed' ((Resolve-FullPath (Join-Path $absolute '..\dd-ssis-extract'.Replace('\', [IO.Path]::DirectorySeparatorChar))) -eq $absolute)

# job ownership: the record decides; without one, only -AdoptJob and the installer's signature
$JobName = 'dd-ssis-extract'
$jobDescription = 'x'
foreach ($definition in Import-Definitions (Join-Path $root 'install-dd-ssis-extract.ps1') 'Test-OwnedJob' @()) { . ([scriptblock]::Create($definition)) }
function Read-State($kind, $name) { @{ created = $script:record } }
function Invoke-Sql { [pscustomobject]@{ Rows = @([pscustomobject]@{ n = $script:signature }) } }
$owned = '11111111-1111-1111-1111-111111111111'; $other = '22222222-2222-2222-2222-222222222222'
foreach ($c in @(
  @{ name = 'record names the job'; record = @("job:$owned"); signature = 0; adopt = $false; id = $owned; expect = $true }
  @{ name = 'record names another job, even with the signature and -AdoptJob'; record = @("job:$owned"); signature = 1; adopt = $true; id = $other; expect = $false }
  @{ name = 'no record, signature, no -AdoptJob'; record = @(); signature = 1; adopt = $false; id = $other; expect = $false }
  @{ name = 'no record, signature, -AdoptJob'; record = @(); signature = 1; adopt = $true; id = $other; expect = $true }
  @{ name = 'no record, no signature, -AdoptJob'; record = @(); signature = 0; adopt = $true; id = $other; expect = $false }
)) {
  $script:record = $c.record; $script:signature = $c.signature; $AdoptJob = $c.adopt
  Check "job ownership: $($c.name)" ((Test-OwnedJob $c.id) -eq $c.expect)
}

if ($failures) { "$failures check(s) failed"; exit 1 }
'all checks passed'
