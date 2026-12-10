# dd-ssis-extract

Uploads your SSIS catalog (projects, parameters, environments), its run history and the SQL Server Agent jobs that run it
to Datadog Data Observability, which turns them into SSIS lineage and job runs. It is fetch only: no parsing happens on
your server, and the secrets listed in [What is uploaded](#what-is-uploaded) are redacted before anything leaves it.

| File | What it is |
|---|---|
| `dd-ssis-extract.ps1` | the fetcher: one run writes one import zip and uploads it |
| `install-dd-ssis-extract.ps1` | installs the fetcher as a SQL Server Agent job under a least-privilege account (or uninstalls it) |

## Prerequisites

- SQL Server 2016 or later with the SSISDB catalog, SQL Server Agent running, Windows PowerShell 5.1 or PowerShell 7.
- Run the installer on the SQL Server host, in an elevated PowerShell, as a Windows login that is **sysadmin** on the
  instance. SSISDB only accepts Windows authentication.
- A Windows account for the job to run as, e.g. `CONTOSO\svc_ddextract` (a domain account) or `SQLHOST\ddextract` (a
  local one). Don't use an administrator. The installer grants it everything it needs in SQL Server and on the files.
  SQL Server's documentation also lists the Windows **Log on as a batch job** right for Agent proxy accounts. On our
  test host (Windows Server, SQL Server 2022) the job ran without it, but if your job fails before the fetcher starts
  with a logon error (for example "the user has not been granted the requested logon type"), grant it: Local Security
  Policy (`secpol.msc`) > Local Policies > User Rights Assignment > **Log on as a batch job**, or the same setting in
  a Group Policy for domain hosts.
- Outbound HTTPS to `data-obs-intake.<site>` (e.g. `data-obs-intake.datadoghq.com`), directly or through a proxy.
- A Datadog API key in a file. Create the file, restrict it, then write the key:

  ```powershell
  New-Item -ItemType Directory -Force C:\dd-ssis-extract | Out-Null
  New-Item -ItemType File -Force C:\dd-ssis-extract\api_key | Out-Null
  icacls C:\dd-ssis-extract\api_key /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:F' 'BUILTIN\Administrators:F'
  Set-Content -NoNewline C:\dd-ssis-extract\api_key '<API key>'
  ```

  The installer then grants read on this file to the run-as account only. The fetcher refuses a key file that broad
  groups (Users, Everyone, ...) can read. The key never goes on a command line or into the job definition. The job's
  key file always wins over a `DD_API_KEY` environment variable set on the host, so each job uploads to the org of its
  own key file.

## What is uploaded

Each run writes one zip with, for the projects `-Projects` selects:

- the SSIS catalog rows: folders, projects, packages, parameters, environment references, environments and their
  variables;
- each project's deployed project file (`.ispac`), exactly as `catalog.get_project` returns it;
- the executions in the history window, their task statistics and their error, task failed and warning messages;
- the SQL Server Agent jobs that run those projects, with all their steps, schedules and history;
- the server's name, version and UTC offset, and your `-Overrides` file if you pass one.

What is redacted before the zip is written:

- the value of every parameter and environment variable marked **sensitive**;
- password, `pwd` and API key values (`Password=...`, `Pwd=...`, `*ApiKey=...`, `-ApiKey ...`) in Agent job step
  commands, Agent job history messages and SSIS event messages. A quoted value (`Password='a;b'`, `Password="a;b"`, or
  `Password=\"a;b\"` as `dtexec` arguments in job steps escape it) is redacted whole.

What is not redacted: the project file is uploaded as deployed. SSISDB stores sensitive values encrypted and
`catalog.get_project` returns the project with its sensitive values removed (`DontSaveSensitive`), so a password in a
connection manager's sensitive property, or a sensitive parameter, is not in it. A credential written as a plain
value, for example a literal in an expression, an unmarked variable or parameter, or a connection string in a
non-sensitive property, is part of the project file and is uploaded. Mark such values **sensitive** in the project
(or move them to a sensitive parameter or environment variable) before you install.

## What the installer creates

| Object | Why |
|---|---|
| SQL login for the run-as account | to connect with Windows authentication |
| SSISDB user, member of `ssis_logreader` | to read `catalog.executions`, `catalog.executable_statistics` and `catalog.event_messages` (run history and the error, task failed and warning messages of each run) |
| SSISDB `READ` and `READ_OBJECTS` on each catalog folder your `-Projects` patterns name | to read the projects, parameters and environments, and to download the deployed `.ispac` (`catalog.get_project`); project-level `READ` is not enough |
| SSISDB `READ` on each environment a selected project references in another folder, and `READ` (not `READ_OBJECTS`) on that folder | so the job can read environments referenced by absolute path; the folder's other projects and environments stay hidden |
| msdb user, member of `SQLAgentReaderRole` | to read the Agent jobs, steps, schedules and history that run the selected projects |
| Credential (`dd_ssis_extract_cred`) and Agent proxy (`dd_ssis_extract_proxy`) for the CmdExec subsystem | so the job runs as the run-as account and not as the Agent service account |
| Agent job (`dd-ssis-extract`) with one CmdExec step and its own schedule | runs the fetcher on your schedule; its output goes to `<OutRoot>\last-run.log` |
| `<InstallDir>` (read for the account), `<OutRoot>` (modify for the account) | the fetcher, and the import zips (uploaded ones move to `sent\`, deleted after 7 days; ones over the intake's 32 MiB limit move to `rejected\`, kept until you delete them) |
| read on the key file for the account | so the job can read its API key |
| ownership records in `%ProgramData%\dd-ssis-extract\state` | what the installer created, so uninstall removes only that (see [Uninstall](#uninstall)) |

Running the installer again with the same arguments changes nothing, apart from setting the credential's password
again (so a rotated password is picked up). With different arguments it updates the job's step and schedule in place,
and the job keeps its history. It never edits a schedule another job shares: if the job's schedule is shared, the
installer gives this job its own schedule first, then detaches the shared one from this job (the other jobs keep it
unchanged), so a failure leaves the job scheduled as before. The installer
records each object as soon as it creates it, so if an install fails halfway, running it again finishes the job and
uninstall still removes what the failed run created.

## Install

```powershell
.\install-dd-ssis-extract.ps1 -Projects 'Sales\Nightly_*','Finance\GL_Load' -Site datadoghq.com `
  -RunAs (Get-Credential CONTOSO\svc_ddextract) -EveryHours 1 -StartTime 00:50 -StartNow
```

| Parameter | Default | |
|---|---|---|
| `-Projects` | required | SSIS catalog projects as `<folder>\<project>`, `-like` wildcards, comma separated |
| `-RunAs` | required | the run-as account and its password (`Get-Credential`); any characters, including non-ASCII ones |
| `-Site` or `-IntakeUrl` | none (local mode: zips stay in `-OutRoot`) | your Datadog site, e.g. `datadoghq.com`, `datadoghq.eu`, `us5.datadoghq.com`. `-IntakeUrl` must be `https://` (plain `http://` only to `localhost`, for testing); redirects are not followed |
| `-ApiKeyFile` | `<InstallDir>\api_key` | the key file from the prerequisites |
| `-HistoryDays` | `7` | how far back each run reads executions and job history |
| `-EveryHours`, `-StartTime` | `24`, `05:00` | the schedule, in server local time (`24` = daily; `-StartTime` as `HH:mm`, `00:00` to `23:59`) |
| `-SqlInstance` | `.` (this host's default instance) | `HOST\INSTANCE` for a named instance |
| `-JobName`, `-ProxyName`, `-CredentialName` | `dd-ssis-extract`, `dd_ssis_extract_proxy`, `dd_ssis_extract_cred` | rename to fit your conventions |
| `-InstallDir`, `-OutRoot` | `C:\dd-ssis-extract`, `C:\dd-export` | use a separate `-InstallDir` per SQL Server instance |
| `-HttpProxy` | the system proxy | e.g. `http://proxy.contoso.com:8080` |
| `-Overrides` | none | an `overrides.json` for the interpreter, e.g. to map SQL Server host names to Datadog accounts |
| `-StartNow` | off | run the job once right after installing |
| `-AdoptJob` | off | take ownership of a job an earlier installer version created (see [Uninstall](#uninstall)) |

Relative paths (`-ApiKeyFile`, `-Overrides`, `-InstallDir`, `-OutRoot`) are resolved against the current directory
before they are checked and written into the job, so the job gets absolute paths.

It stops with an error, having changed nothing, when a required parameter is missing, when the key file doesn't
exist, when `-IntakeUrl` isn't HTTPS, when no catalog folder matches `-Projects`, when a job named `-JobName` exists
that this installer has no record of creating (see `-AdoptJob` under [Uninstall](#uninstall)), or when the ownership records can't be trusted (see [Uninstall](#uninstall)). It
also stops as soon as a permission change on a file or folder fails (`icacls`), instead of continuing with a job that
couldn't read its files.

To upload to more than one Datadog org, install once per org with its own `-JobName`, `-ApiKeyFile` and `-OutRoot`.
The fetcher uploads every pending zip in its `-OutRoot`, so two orgs must never share one.

To extract from more than one SQL Server instance on the same host, install once per instance (`-SqlInstance`) with
its own `-InstallDir`: uninstall checks only its own instance's jobs before it deletes the fetcher script.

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

## Troubleshooting

| In `last-run.log` or the job history | What to do |
|---|---|
| `error: <source>: ...` with `(N errors)` | one part could not be read; the rest of the import is still written and uploaded, with the error in its manifest. For example, if the Agent job history can't be read, the import has no `job_history.json` and the error says why |
| `upload failed: ...: ... over the intake's 33554432 byte limit; not uploaded, moved to ...\rejected` | the import is too big to upload. It is reported once and moved out of the queue, so later runs don't retry it. Narrow `-Projects` or lower `-HistoryDays`, then delete the zip from `rejected\` |
| `-IntakeUrl ... must be https` | use `-Site`, or an `https://` intake URL |
| `upload import: http 3xx` | the intake URL redirects; the fetcher doesn't follow redirects, so the API key never goes to another host. Use the final URL, or `-Site` |
| the job fails before the fetcher starts, with a logon error | grant the run-as account **Log on as a batch job** (see [Prerequisites](#prerequisites)) |
| `the installer's ownership records can't be trusted` | see [Uninstall](#uninstall) |

## Uninstall

```powershell
.\install-dd-ssis-extract.ps1 -Uninstall -JobName dd-ssis-extract
```

This removes the job, but only one the installer created: it records the job's id when it creates it. Any other job
with that name is left alone and uninstall (or install) stops, having changed nothing.

Jobs installed by an earlier version of the installer have no such record. To keep managing one, run the install (or
the uninstall) once with `-AdoptJob`: the installer then takes ownership of the job named `-JobName`, but only if it
still has the installer's description and runs the fetcher in its first step, and never when a record names another
job.

The key file is yours, so it is kept; add `-RemoveApiKeyFile` to delete it, which only happens if no other job uses the
same file. The installer records what it created itself, per SQL Server instance: the job, the login, the users, the
role memberships, the folder and environment permissions, the credential and the proxy. Those records (UTF-8 JSON) live
in `%ProgramData%\dd-ssis-extract\state`. The installer creates that folder owned by Administrators, with access for
SYSTEM and administrators only, and it stops (install or uninstall, changing nothing) if the folder, its parent or a
record is owned or changeable by anyone else: by default any user can create folders under `%ProgramData%`, so a
folder someone else created could otherwise steer what uninstall removes. Uninstall removes only the recorded objects,
and only once no other job still uses them:

- the proxy, once no other job runs through it;
- the credential, once no proxy uses it;
- the account's grants, users and login, and the read on the key file that the installer granted it (recorded by the
  account's SID, so it goes even after the account is deleted), once no other job runs as that account through any
  proxy. A grant the account already had on the key file is kept, and so is the key file grant of an install made by
  an earlier version, which didn't record it;
- the fetcher script, once no other job on the same SQL Server instance runs it from `-InstallDir` (so give each
  instance its own `-InstallDir`).

Anything that existed before you installed (a login your DBA created, for example) is left alone. Imports in
`-OutRoot` are kept; delete the folder yourself if you don't need them. Pass `-InstallDir` and `-ApiKeyFile` if you
changed them; the proxy, credential and account are read from the job itself.

Reinstalling with a different `-CredentialName` or `-RunAs` rebinds the proxy, then removes the old credential and
the old account's grants, and the old account's read on the key file, if the installer created them and nothing else
uses them. If another job uses the same proxy
or credential, the installer stops with an error instead, because rebinding would change who that job runs as.

## Known limitations

- Agent jobs are selected by the SSIS job steps that run a selected project from the catalog
  (`/ISSERVER "\SSISDB\<folder>\<project>\..."`). A job that starts packages from a T-SQL step through
  `catalog.create_execution` and `catalog.start_execution` isn't recognized, so its job, schedules and Agent history
  aren't uploaded. The executions themselves are, because they are in the SSIS catalog.
- Read on environments referenced from another folder is granted at install time. If a project starts referencing
  another folder's environment later, run the installer again with the same arguments, or that environment is missing
  from the imports.
- Uninstall only sees the jobs of the SQL Server instance it connects to. Two instances sharing one `-InstallDir` can
  lose the shared fetcher script; use one `-InstallDir` per instance.

## License

Apache-2.0, see [LICENSE](LICENSE). The scripts use only Windows PowerShell and .NET, with no third-party
dependencies.
