[CmdletBinding()]
param(
    [switch]$PurgeData,
    [switch]$KeepData
)

$ErrorActionPreference = "Stop"

$installDir = Join-Path $env:LOCALAPPDATA "Programs\Portling"
$dataDir = Join-Path $env:APPDATA "Portling"
$startShortcut = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Portling.lnk"
$desktopShortcut = Join-Path ([Environment]::GetFolderPath("Desktop")) "Portling.lnk"

Get-Process -Name "portling" -ErrorAction SilentlyContinue | ForEach-Object {
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 300

foreach ($shortcut in @($startShortcut, $desktopShortcut)) {
    if (Test-Path $shortcut) {
        Remove-Item -Path $shortcut -Force
        Write-Host "Removed shortcut: $shortcut"
    }
}

# Remove user-level autostart entry if present
$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
if (Test-Path $runKey) {
    $existing = Get-ItemProperty -Path $runKey -Name "Portling" -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Remove-ItemProperty -Path $runKey -Name "Portling" -ErrorAction SilentlyContinue
        Write-Host "Removed Start with Windows entry."
    }
}

# Remove install dir from User PATH if present
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath) {
    $filtered = $userPath -split ';' | Where-Object {
        $_.Trim() -ne '' -and $_.Trim().ToLowerInvariant() -ne $installDir.ToLowerInvariant()
    }
    $updated = $filtered -join ';'
    if ($updated -ne $userPath) {
        [Environment]::SetEnvironmentVariable("Path", $updated, "User")
        Write-Host "Removed $installDir from User PATH."
    }
}

if (Test-Path $installDir) {
    Remove-Item -Path $installDir -Recurse -Force
    Write-Host "Removed installation directory: $installDir"
}

if (Test-Path $dataDir) {
    $shouldPurge = $false
    if ($PurgeData) {
        $shouldPurge = $true
    } elseif ($KeepData) {
        $shouldPurge = $false
    } else {
        $reply = Read-Host "Remove saved Portling settings in $dataDir? [y/N]"
        if ($reply -match '^[yY]') {
            $shouldPurge = $true
        }
    }

    if ($shouldPurge) {
        Remove-Item -Path $dataDir -Recurse -Force
        Write-Host "Removed user data directory: $dataDir"
    } else {
        Write-Host "Preserved user data directory: $dataDir"
    }
}

Write-Host "Portling uninstall complete."
