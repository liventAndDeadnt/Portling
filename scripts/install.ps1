[CmdletBinding()]
param(
    [switch]$Build,
    [switch]$NoDesktop,
    [switch]$AddToPath
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$repoRoot = Split-Path -Parent $scriptDir
$installDir = Join-Path $env:LOCALAPPDATA "Programs\Portling"
$installedExe = Join-Path $installDir "portling.exe"
$installedCli = Join-Path $installDir "portling-cli.exe"
$releaseExe = Join-Path $repoRoot "target\release\portling.exe"
$releaseCli = Join-Path $repoRoot "target\release\portling-cli.exe"

Push-Location $repoRoot
try {
    if ($Build -or -not (Test-Path $releaseExe)) {
        Write-Host "Building Portling release binary..."
        cargo build --release --locked
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    }

    if (-not (Test-Path $releaseExe)) {
        throw "Release binary not found at $releaseExe"
    }

    # Stop any running Portling process before replacing the binary.
    Get-Process -Name "portling" -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300

    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    Copy-Item -Path $releaseExe -Destination $installedExe -Force
    if (Test-Path $releaseCli) {
        Copy-Item -Path $releaseCli -Destination $installedCli -Force
    }

    # Create Start Menu shortcut
    $startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
    $startShortcut = Join-Path $startMenuDir "Portling.lnk"
    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($startShortcut)
    $sc.TargetPath = $installedExe
    $sc.WorkingDirectory = $installDir
    $sc.IconLocation = "$installedExe,0"
    $sc.Description = "Portling Local Port and Dev Process Manager"
    $sc.Save()

    if (-not $NoDesktop) {
        $desktopDir = [Environment]::GetFolderPath("Desktop")
        $desktopShortcut = Join-Path $desktopDir "Portling.lnk"
        $dsc = $wsh.CreateShortcut($desktopShortcut)
        $dsc.TargetPath = $installedExe
        $dsc.WorkingDirectory = $installDir
        $dsc.IconLocation = "$installedExe,0"
        $dsc.Description = "Portling Local Port and Dev Process Manager"
        $dsc.Save()
    }

    if ($AddToPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if ($userPath) {
            $entries = $userPath -split ';' | Where-Object { $_.Trim() -ne '' }
        }
        if ($entries -notcontains $installDir) {
            $newPath = ($entries + $installDir) -join ';'
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
            Write-Host "Added $installDir to User PATH."
        }
    }

    Write-Host "Installed Portling to $installedExe"
    Write-Host "Start Menu shortcut: $startShortcut"
}
finally {
    Pop-Location
}
