<#
.SYNOPSIS
    Install (or remove) Machine Mail (Dirgha Inbox) as a per-user Scheduled Task
    that starts at logon, or as a Windows service via sc.exe with -AsService.

.DESCRIPTION
    Default: registers Scheduled Task "MachineMail" running

        <python> -m inbox serve --host 127.0.0.1 --port 8090 --db <DbPath> --no-mailgw

    at logon with WorkingDirectory = <RepoPath>. This needs no admin rights and
    works with a stock python.org / uv Python: a plain console app cannot answer
    the Windows Service Control Manager handshake, so the Scheduled Task is the
    reliable channel.

    -AsService: uses sc.exe create instead (run elevated). Without a service
    wrapper the process will not report SERVICE_RUNNING to the SCM, so prefer
    NSSM or WinSW for a true service; the switch is here for wrapped binaries
    and for operators who want the sc.exe registration.

    Idempotent: an existing task or service with the same name is removed first.
    -Uninstall removes both the Scheduled Task and any service of that name; the
    SQLite database is left untouched.

    Console login (optional): set a user environment variable before installing

        [Environment]::SetEnvironmentVariable('INBOX_CONSOLE_PASSWORD', 'change-me', 'User')

    or point INBOX_CONSOLE_PASSWORD_FILE at a file only you can read. Without
    either, the console is an unauthenticated local demo bound to 127.0.0.1.

.PARAMETER PythonPath
    Path to python.exe (or the py launcher). Default: `py` if on PATH, else `python`.

.PARAMETER RepoPath
    Machine Mail checkout (must contain inbox\__main__.py). Default: the repo
    two levels above this script.

.PARAMETER DbPath
    SQLite database path. Default: %LOCALAPPDATA%\machine-mail\inbox.db.

.PARAMETER Port
    Loopback console port. Default: 8090.

.PARAMETER AsService
    Register a Windows service with sc.exe instead of a Scheduled Task (elevated).

.PARAMETER Uninstall
    Remove the Scheduled Task and any service of the same name.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging\windows\install-service.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File packaging\windows\install-service.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$PythonPath = "",
    [string]$RepoPath = "",
    [string]$DbPath = "",
    [int]$Port = 8090,
    [string]$TaskName = "MachineMail",
    [string]$ServiceName = "MachineMail",
    [switch]$AsService,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

if (-not $RepoPath) {
    $RepoPath = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
}
if (-not $DbPath) {
    $DbPath = Join-Path $env:LOCALAPPDATA "machine-mail\inbox.db"
}
if (-not $PythonPath) {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if ($py) {
        $PythonPath = $py.Source
    } else {
        $py = Get-Command python -ErrorAction SilentlyContinue
        if ($py) {
            $PythonPath = $py.Source
        } else {
            throw "No Python found on PATH. Pass -PythonPath <path-to-python.exe>."
        }
    }
}

function Remove-MachineMailTask {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed Scheduled Task '$TaskName'."
    }
}

function Remove-MachineMailService {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        & sc.exe stop $ServiceName | Out-Null
        & sc.exe delete $ServiceName | Out-Null
        Write-Host "Removed Windows service '$ServiceName'."
    }
}

if ($Uninstall) {
    Remove-MachineMailTask
    Remove-MachineMailService
    Write-Host "Machine Mail service removed. Data at '$DbPath' was left untouched."
    exit 0
}

if (-not (Test-Path -LiteralPath $RepoPath -PathType Container)) {
    throw "RepoPath not found: $RepoPath"
}
if (-not (Test-Path -LiteralPath (Join-Path $RepoPath "inbox\__main__.py") -PathType Leaf)) {
    throw "RepoPath does not look like a Machine Mail checkout (inbox\__main__.py missing): $RepoPath"
}

$dbDir = Split-Path -Parent $DbPath
if ($dbDir -and -not (Test-Path -LiteralPath $dbDir)) {
    New-Item -ItemType Directory -Path $dbDir -Force | Out-Null
}

$arguments = "-m inbox serve --host 127.0.0.1 --port $Port --db `"$DbPath`" --no-mailgw"

if ($AsService) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "-AsService needs an elevated PowerShell (Run as Administrator)."
    }
    Remove-MachineMailService
    Remove-MachineMailTask
    $binPath = "`"$PythonPath`" $arguments"
    & sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= "Machine Mail (Dirgha Inbox)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe create failed with exit code $LASTEXITCODE"
    }
    & sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
    # sc.exe has no working-directory setting; PYTHONPATH lets `-m inbox` resolve.
    [Environment]::SetEnvironmentVariable("PYTHONPATH", $RepoPath, "Machine")
    Write-Host "Installed Windows service '$ServiceName' (sc.exe)."
    Write-Host "Note: a bare python.exe does not implement the SCM handshake; if 'sc start' fails with"
    Write-Host "error 1053, use the default Scheduled Task mode or wrap the command with NSSM/WinSW."
} else {
    Remove-MachineMailTask
    $action = New-ScheduledTaskAction -Execute $PythonPath -Argument $arguments -WorkingDirectory $RepoPath
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
        -Description "Machine Mail (Dirgha Inbox) local console on 127.0.0.1:$Port" -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Installed Scheduled Task '$TaskName' (runs at logon)."
}

Write-Host "  console:   http://127.0.0.1:$Port/"
Write-Host "  health:    http://127.0.0.1:$Port/healthz"
Write-Host "  database:  $DbPath"
Write-Host "  uninstall: powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Uninstall"
