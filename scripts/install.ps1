# Lockbox Windows CLI installer (downloads latest GitHub Release, verifies SHA-256, updates User PATH)
# Usage:
#   irm https://raw.githubusercontent.com/makerstufferupper/lockbox/main/scripts/install.ps1 | iex
# Optional env vars:
#   $env:LOCKBOX_VERSION = "2.0.1"   # install a specific version instead of latest
#   $env:LOCKBOX_INSTALL_DIR = "..." # custom install directory

$ErrorActionPreference = "Stop"

$Repo = "makerstufferupper/lockbox"
$Arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) { "arm64" } else { "amd64" }

if ($env:LOCKBOX_VERSION) {
    $Version = $env:LOCKBOX_VERSION.TrimStart("v")
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "lockbox-installer" }
    $Version = $Release.tag_name.TrimStart("v")
}

$Tag = "v$Version"
$ArchiveName = "lockbox_${Version}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lockbox-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $ArchiveName
    $SumsPath = Join-Path $TmpDir "SHA256SUMS"

    Write-Host "Downloading Lockbox $Tag ($ArchiveName)..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$ArchiveName" -OutFile $ZipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match ("\s+" + [regex]::Escape($ArchiveName) + "$") } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Could not find checksum entry for $ArchiveName in SHA256SUMS"
    }
    $Expected = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "Checksum mismatch! Expected $Expected, got $Actual"
    }
    Write-Host "Checksum verified ($Actual)."

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    $InstallDir = if ($env:LOCKBOX_INSTALL_DIR) { $env:LOCKBOX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\lockbox" }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    Copy-Item -Force -Path (Join-Path $ExtractDir "lockbox.exe") -Destination (Join-Path $InstallDir "lockbox.exe")
    if (Test-Path (Join-Path $ExtractDir "lockboxd.exe")) {
        Copy-Item -Force -Path (Join-Path $ExtractDir "lockboxd.exe") -Destination (Join-Path $InstallDir "lockboxd.exe")
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathEntries = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($PathEntries -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH."
    }

    Write-Host "Installed Lockbox $Tag to $InstallDir"
    Write-Host "Run: lockbox --version"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
