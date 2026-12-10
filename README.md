# dd-ssis-extract

Uploads your SSIS catalog (projects, parameters, environments), its run history and the SQL Server Agent jobs that run it
to Datadog Data Observability, which turns them into SSIS lineage and job runs. It is fetch only: no parsing happens on
your server, and secrets are redacted before anything leaves it.

| File | What it is |
|---|---|
| `dd-ssis-extract.ps1` | the fetcher: one run writes one import zip and uploads it |
| `install-dd-ssis-extract.ps1` | installs the fetcher as a SQL Server Agent job under a least-privilege account (or uninstalls it) |

## Prerequisites

- SQL Server 2016 or later with the SSISDB catalog, SQL Server Agent running, Windows PowerShell 5.1 or PowerShell 7.
- Run the installer on the SQL Server host, in an elevated PowerShell, as a Windows login that is **sysadmin** on the
  instance. SSISDB only accepts Windows authentication.
- A Windows account for the job to run as, e.g. `CONTOSO\svc_ddextract` (a domain account) or `SQLHOST\ddextract` (a
  local one). It needs no rights beyond what the installer grants. Don't use an administrator.
- Outbound HTTPS to `data-obs-intake.<site>` (e.g. `data-obs-intake.datadoghq.com`), directly or through a proxy.
- A Datadog API key in a file. Create the file, restrict it, then write the key:

  ```powershell
  New-Item -ItemType Directory -Force C:\dd-ssis-extract | Out-Null
  New-Item -ItemType File -Force C:\dd-ssis-extract\api_key | Out-Null
  icacls C:\dd-ssis-extract\api_key /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:F' 'BUILTIN\Administrators:F'
  Set-Content -NoNewline C:\dd-ssis-extract\api_key '<API key>'
  ```

  The installer then grants read on this file to the run-as account only. The fetcher refuses a key file that broad
  groups (Users, Everyone, ...) can read. The key never goes on a command line or into the job definition.

## What the installer creates

| Object | Why |
|---|---|
| SQL login for the run-as account | to connect with Windows authentication |
| SSISDB user, member of `ssis_logreader` | to read `catalog.executions`, `catalog.executable_statistics` and `catalog.event_messages` (run history and the error, task failed and warning messages of each run) |
| SSISDB `READ` and `READ_OBJECTS` on each catalog folder your `-Projects` patterns name | to read the projects, parameters and environments, and to download the deployed `.ispac` (`catalog.get_project`); project-level `READ` is not enough |
| msdb user, member of `SQLAgentReaderRole` | to read the Agent jobs, steps, schedules and history that run the selected projects |
| Credential (`dd_ssis_extract_cred`) and Agent proxy (`dd_ssis_extract_proxy`) for the CmdExec subsystem | so the job runs as the run-as account and not as the Agent service account |
| Agent job (`dd-ssis-extract`) with one CmdExec step | runs the fetcher on your schedule; its output goes to `<OutRoot>\last-run.log` |
| `<InstallDir>` (read for the account), `<OutRoot>` (modify for the account) | the fetcher, and the import zips (uploaded ones move to `sent\`, deleted after 7 days) |

Running the installer again with the same arguments changes nothing, apart from setting the credential's password
again (so a rotated password is picked up). With different arguments it updates the job's step and schedule in place,
and the job keeps its history.

## Install

```powershell
.\install-dd-ssis-extract.ps1 -Projects 'Sales\Nightly_*','Finance\GL_Load' -Site datadoghq.com `
  -RunAs (Get-Credential CONTOSO\svc_ddextract) -EveryHours 1 -StartTime 00:50 -StartNow
```

| Parameter | Default | |
|---|---|---|
| `-Projects` | required | SSIS catalog projects as `<folder>\<project>`, `-like` wildcards, comma separated |
| `-RunAs` | required | the run-as account and its password (`Get-Credential`) |
| `-Site` or `-IntakeUrl` | none (local mode: zips stay in `-OutRoot`) | your Datadog site, e.g. `datadoghq.com`, `datadoghq.eu`, `us5.datadoghq.com` |
| `-ApiKeyFile` | `<InstallDir>\api_key` | the key file from the prerequisites |
| `-HistoryDays` | `7` | how far back each run reads executions and job history |
| `-EveryHours`, `-StartTime` | `24`, `05:00` | the schedule, in server local time (`24` = daily) |
| `-SqlInstance` | `.` (this host's default instance) | `HOST\INSTANCE` for a named instance |
| `-JobName`, `-ProxyName`, `-CredentialName` | `dd-ssis-extract`, `dd_ssis_extract_proxy`, `dd_ssis_extract_cred` | rename to fit your conventions |
| `-InstallDir`, `-OutRoot` | `C:\dd-ssis-extract`, `C:\dd-export` | |
| `-HttpProxy` | the system proxy | e.g. `http://proxy.contoso.com:8080` |
| `-Overrides` | none | an `overrides.json` for the interpreter, e.g. to map SQL Server host names to Datadog accounts |
| `-StartNow` | off | run the job once right after installing |

It stops with an error, having changed nothing, when a required parameter is missing, when the key file doesn't
exist, or when no catalog folder matches `-Projects`.

To upload to more than one Datadog org, install once per org with its own `-JobName`, `-ApiKeyFile` and `-OutRoot`.
The fetcher uploads every pending zip in its `-OutRoot`, so two orgs must never share one.

## Verify the first import

Start the job (or pass `-StartNow`), then read `<OutRoot>\last-run.log`. A good run ends with:

```
dd-ssis-extract <run id> -> C:\dd-export\ssis-<run id>.zip (0 errors)
uploaded ssis-<run id>.zip as import <import id> (HTTP 202)
```

The job history shows the outcome too: SSMS, SQL Server Agent > Jobs > `dd-ssis-extract` > View History. The job
fails when anything went wrong: a pattern that matches nothing, a read that was denied, or an upload that failed.
In Datadog, the SSIS packages and their tasks appear in Data Observability lineage, and their runs on the jobs
pages, a few minutes after the first upload.

## Uninstall

```powershell
.\install-dd-ssis-extract.ps1 -Uninstall -JobName dd-ssis-extract
```

This removes the job. The key file is yours, so it is kept; add `-RemoveApiKeyFile` to delete it, which only happens
if no other job uses the same file. The installer records what it created itself, per SQL Server instance: the login,
the users, the role memberships, the folder permissions, the credential and the proxy. That record lives in
`%ProgramData%\dd-ssis-extract\state` (SYSTEM and administrators only). Uninstall removes only those objects, and only once
no other job still uses them:

- the proxy, once no other job runs through it;
- the credential, once no proxy uses it;
- the account's grants, users and login, once no other job runs as that account through any proxy;
- the fetcher script, once no other job runs it from `-InstallDir`.

Anything that existed before you installed (a login your DBA created, for example) is left alone. Imports in
`-OutRoot` are kept; delete the folder yourself if you don't need them. Pass `-InstallDir` and `-ApiKeyFile` if you
changed them; the proxy, credential and account are read from the job itself.

Reinstalling with a different `-CredentialName` or `-RunAs` rebinds the proxy, then removes the old credential and
the old account's grants if the installer created them and nothing else uses them. If another job uses the same proxy
or credential, the installer stops with an error instead, because rebinding would change who that job runs as.

## License

Apache-2.0, see [LICENSE](LICENSE). The scripts use only Windows PowerShell and .NET, with no third-party
dependencies.
