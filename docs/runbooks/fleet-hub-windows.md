# Run the Python Fleet Hub with Windows Task Scheduler

Task Scheduler runs the native Python Fleet Hub as a background task on a dedicated Windows host with local NTFS storage. It starts the task at boot and relaunches the Hub after it exits. WinSW can host a console program under the Windows Service Control Manager and offers service controls and rolling logs, with a separate wrapper binary and configuration to review and maintain. Register the Python Hub with Task Scheduler. The Service Control Manager expects a service entry point that the Hub's console CLI does not implement. [WinSW](https://github.com/winsw/winsw) · [Windows service entry point](https://learn.microsoft.com/en-us/windows/win32/services/service-entry-point)

The `windows-native-acceptance` job contains a probe for this setup on a disposable GitHub-hosted `windows-latest` runner. Use its passing step for the checkout reported in the log. A pull request run can exercise a GitHub test merge. The log records that exact Brigade SHA, the Windows build and image revision, the Python version, and the SQLite version and source ID loaded by Python. The probe registers a boot trigger and starts the task on demand. It exercises authenticated ingestion and dashboard enrollment, kills the Hub process and waits for Scheduler to restart it, checks NTFS access, and starts a second Hub from an online backup. A machine restart, startup before operator sign-in after an actual boot, and sleep, hibernate, and wake behavior need separate testing on the intended hardware. Sleep suspends the Hub and its clients may need to catch up after wake. Wake timers and power policy are managed separately.

## Prepare the account, files and runtime

Start Windows PowerShell with **Run as administrator** for setup. Use the built-in LocalService account with the `ServiceAccount` logon type and limited run level. It needs no password or desktop sign-in. LocalService is a shared Windows identity. Any other process running under it can use the Hub's grants, so reserve the host for compatible workloads. [LocalService account](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account) · [Task Scheduler logon types](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)

Choose a fresh root on a fixed NTFS volume. Keep the database, `-wal` and `-shm` sidecars together under the state directory. Use local storage outside SMB, NFS and cloud-sync folders. Protect the directories before writing any token, state or log. The commands below give Administrators and SYSTEM full control. LocalService can read the launcher, runtime and token. It can modify state and logs. The setup replaces the inherited and explicit access rules on the empty `Backup Copies` directory with two inheritable full-control grants for SYSTEM and Administrators.

```powershell
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'Brigade Hub'
if (Test-Path -LiteralPath $root) { throw 'Choose a fresh Hub root for this setup' }
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') {
    throw 'Choose a fixed NTFS volume'
}
New-Item -ItemType Directory -Path $root | Out-Null
& icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:RX'
if ($LASTEXITCODE -ne 0) { throw 'Could not protect the Hub root' }
foreach ($name in @('Task Control', 'Python Environment', 'Private Tokens', 'Live State', 'Hub Logs', 'Backup Copies')) {
    $directory = Join-Path $root $name
    New-Item -ItemType Directory -Path $directory | Out-Null
    if ($name -eq 'Backup Copies') {
        $acl = Get-Acl -LiteralPath $directory
        $acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', 'Access')
        Set-Acl -LiteralPath $directory -AclObject $acl
        continue
    }
    $rights = if ($name -in @('Live State', 'Hub Logs')) { 'M' } else { 'RX' }
    & icacls.exe $directory /grant:r "*S-1-5-19:(OI)(CI)$rights"
    if ($LASTEXITCODE -ne 0) { throw "Could not grant LocalService access to $name" }
}
```

Install a specific reviewed release or full commit into the protected environment. For a source install, start with a clean checkout at the reviewed SHA. Set `$basePython` to the absolute path of a specific machine-wide installation of native Python readable by LocalService. Set `$source` to the clean checkout path and `$expectedRef` to its reviewed full SHA.

```powershell
$ref = git -C $source rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $ref -cne $expectedRef -or (git -C $source status --porcelain)) {
    throw 'Expected a clean checkout of the reviewed commit'
}
$environment = Join-Path $root 'Python Environment'
& $basePython -m venv $environment
if ($LASTEXITCODE -ne 0) { throw 'Could not create the Python environment' }
$python = Join-Path $environment 'Scripts\python.exe'
& $python -m pip install --no-deps $source
if ($LASTEXITCODE -ne 0) { throw 'Could not install the reviewed Brigade checkout' }
$windows = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"Brigade $ref on Windows $($windows.CurrentBuildNumber).$($windows.UBR)"
@'
import platform
import sqlite3

print(platform.python_version())
with sqlite3.connect(":memory:") as connection:
    print(connection.execute("SELECT sqlite_version(), sqlite_source_id()").fetchone())
'@ | & $python -I -
if ($LASTEXITCODE -ne 0) { throw 'Could not identify the Hub runtime' }
```

Before using persistent data, require a SQLite build with the WAL-reset fix. Use 3.51.3 or later, an upstream backport release such as 3.50.7 or 3.44.6, or a vendor build whose changelog confirms the fix. Check the library loaded by the task's Python interpreter again after an upgrade or rollback. [SQLite WAL and the WAL-reset bug](https://sqlite.org/wal.html#the_wal_reset_bug)

Provision a high-entropy admin bearer with an approved secret source. Write it directly to `Private Tokens\hub admin.token` under the protected root as UTF-8 without a BOM. Keep the literal value out of PowerShell arguments, environment variables, transcripts and log files. Check the file's inherited ACL with `icacls.exe` before starting the Hub. Provision node tokens separately to their corresponding clients. Keep network access local to this host for this recipe.

## Register and start the task

Save the following as `Task Control\Launch Hub.ps1` under the protected root. It appends to a local log and returns the Python exit code to Task Scheduler. The script clears the inherited bearer override because Brigade checks that variable before reading the token file.

```powershell
param([string]$Python, [int]$Port = 3774)

Remove-Item Env:BRIGADE_FLEET_TOKEN -ErrorAction SilentlyContinue
$loopback = [Net.IPAddress]::Loopback.IPAddressToString
$log = 'Hub Logs\hub.log'
Add-Content -LiteralPath $log -Value "Hub start $([DateTimeOffset]::UtcNow.ToString('o'))" -Encoding UTF8 -ErrorAction Stop
& $Python -I -u -m brigade fleet serve --engine python --host $loopback --port $Port `
    --db 'Live State\hub.sqlite' --token-file 'Private Tokens\hub admin.token' 2>&1 | Out-File -FilePath $log -Append -Encoding UTF8
$code = $LASTEXITCODE
Add-Content -LiteralPath $log -Value "Hub exit $([DateTimeOffset]::UtcNow.ToString('o')) code=$code" -Encoding UTF8 -ErrorAction Stop
exit $code
```

```powershell
$taskName = 'Brigade Fleet Hub'
$port = 3774
$launcher = Join-Path $root 'Task Control\Launch Hub.ps1'
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}" -Python "{1}" -Port {2}' -f $launcher, $python, $port
$action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments -WorkingDirectory $root
$principal = New-ScheduledTaskPrincipal -UserId 'LOCALSERVICE' -LogonType ServiceAccount -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$startup = New-ScheduledTaskTrigger -AtStartup
$relaunch = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(-30) -RepetitionInterval (New-TimeSpan -Minutes 1)
$relaunch.Repetition.StopAtDurationEnd = $false
Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal `
    -Trigger @($startup, $relaunch) -Settings $settings
Start-ScheduledTask -TaskName $taskName
```

Check `Get-ScheduledTask -TaskName $taskName` and `Get-ScheduledTaskInfo -TaskName $taskName`, then inspect `Hub Logs\hub.log` for the listener startup line. Verify `Get-NetTCPConnection -LocalPort $port -State Listen` shows only IPv4 loopback. Inspect its owning process using `Get-CimInstance Win32_Process` and `Invoke-CimMethod -MethodName GetOwnerSid`. Expect LocalService in Session 0. Check `/health`, then use the admin token from the protected file to read `/nodes` and `/status`. Check that ingestion using an enrolled node credential appears on the repository board.

```powershell
$loopback = [Net.IPAddress]::Loopback.IPAddressToString
$url = "http://${loopback}:$port"
Invoke-RestMethod -UseBasicParsing "$url/health"
$token = [IO.File]::ReadAllText((Join-Path $root 'Private Tokens\hub admin.token')).Trim()
try {
    $headers = @{Authorization = "Bearer $token"}
    Invoke-RestMethod -UseBasicParsing "$url/nodes" -Headers $headers
    Invoke-RestMethod -UseBasicParsing "$url/status" -Headers $headers
} finally {
    Remove-Variable token, headers -ErrorAction SilentlyContinue
}
```

## Restart, logs and removal

The task's `RestartOnFailure` policy covers launch failures. If the Hub exits, the repeating trigger relaunches it on the next one-minute tick. The trigger has no end date, and `IgnoreNew` skips ticks while the task is running. Check the task history in Event Viewer under **Microsoft > Windows > TaskScheduler > Operational** and the private Hub log for the exit and another startup. Confirm health and the existing node and run projection.

For planned maintenance, disable the task before stopping it. If you only stop the task, the next tick relaunches the Hub. Confirm the listener has closed before touching state. If the listener remains, determine its owning process and confirm it belongs to this Hub before stopping that process. Re-enable and start the task to resume operation. Rotate the private append log while the task is stopped and keep archives under the same restricted ACLs. Check free space and log growth during routine maintenance.

For removal, disable and stop the task, verify the port is closed, and run `Unregister-ScheduledTask -TaskName $taskName -Confirm:$false`. Check that the task has disappeared. Preserve any required backup and recovery ledgers before retiring the environment, state and logs. Revoke retired credentials and remove the token files.

## Back up, upgrade and roll back

Run the SQLite online backup from the pinned environment as an administrator while the Hub is serving. Store snapshots under the protected `Backup Copies` directory so they inherit access for SYSTEM and Administrators only. The snapshot contains node and browser credential records and may contain sensitive event data. The live database file alone can omit committed writes still in the WAL. [SQLite Online Backup API](https://www.sqlite.org/backup.html)

```powershell
$db = Join-Path $root 'Live State\hub.sqlite'
$backupRoot = Join-Path $root 'Backup Copies'
$backupJson = & $python -I -m brigade fleet backup --db $db --dest $backupRoot --json
if ($LASTEXITCODE -ne 0) { throw 'Fleet Hub backup failed' }
$backup = $backupJson | ConvertFrom-Json
$backup.files | Select-Object name, sha256, user_version, integrity_check
```

Keep the backup's manifest, the matching Brigade SHA, the OS and runtime versions, and the recovery ledgers. Verify `integrity_check` is `ok` and record the SQLite `user_version` before any upgrade. Backup defaults include a 20 GiB free-space floor. Choose a backup volume and retention suitable for the size of the Hub. Keep a protected off-host copy.

Rehearse the upgrade on a copy with the candidate pinned interpreter and Brigade ref. For the final pre-upgrade snapshot, quiesce clients and verify writes have stopped. Disable and stop the old task, preserve its environment and database directory, then start the candidate against an isolated copy of the state. Verify health, authentication, the schema, and ingestion before sending clients to the upgraded Hub. Keep the prior runtime and snapshot until the rollback window ends.

For rollback after a schema change, use the old interpreter and Brigade ref with a compatible pre-upgrade snapshot. An older Hub may refuse a newer `user_version`. Use `fleet restore` into a clean protected directory with no database or sidecars. Compare the snapshot file's SHA-256 with its manifest. Pass the surviving recovery ledgers via repeated `--ledger` flags so message sequences and policy, roster and claim recovery floors advance safely. The target must be isolated from a running Hub. Arrange the ledger files before the first backup and preserve them outside the databases. See [Restore from a copy](fleet-hub-dogfood.md#restore-from-a-copy) for recovery-ledger handling and client reconciliation.

```powershell
& $previousPython -I -m brigade fleet restore --copy $snapshotDb --db $cleanDb `
    --ledger $backupLedger --ledger $hostLedger --json
if ($LASTEXITCODE -ne 0) { throw 'Fleet Hub restore failed' }
```

`fleet restore` does not create the destination's parent directory and stops if it is missing. Before running it, create that empty directory under the protected Hub root, which is the same pattern the setup uses for `Live State`: the directory inherits the root's SYSTEM and Administrators full-control grants and LocalService read access, and receives no other grants from you. Do not copy the database in beforehand. After the restore, grant LocalService Modify access to the restored state directory and inherited access to its files. Set the protected launcher's `--db` path to that database and the task's `-Python` argument to the previous interpreter before enabling and starting the task. A restore can lose every write after the snapshot, including newly enrolled nodes, revocations, events and policy changes. Reapply post-snapshot security changes before reconnecting clients, then verify the node list and run projection.
