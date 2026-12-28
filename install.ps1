# Install Click on Windows (x86_64 or arm64) with TLS 1.2+ and SHA-256 verification.
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = "michael-berardi/click"
$Arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq "Arm64") { "arm64" } else { "x86_64" }
$Asset = "click-windows-$Arch.exe"

if ($env:CLICK_VERSION) {
    $Tag = $env:CLICK_VERSION
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "click-installer" }
    $Tag = $Release.tag_name
}
if (-not $Tag) {
    throw "click install: could not resolve latest release tag"
}

$InstallDir = if ($env:CLICK_INSTALL_DIR) { $env:CLICK_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\click\bin" }
$CacheDir = Join-Path $env:LOCALAPPDATA "click\cache"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null

$TmpDir = Join-Path $env:TEMP ("click-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
    $BinTmp = Join-Path $TmpDir $Asset
    $SumsTmp = Join-Path $TmpDir "SHA256SUMS"

    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Asset" -OutFile $BinTmp
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsTmp

    $Expected = $null
    foreach ($Line in Get-Content $SumsTmp) {
        if ($Line -match "^([0-9a-fA-F]{64})\s+$([Regex]::Escape($Asset))$") {
            $Expected = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) {
        throw "click install: checksum entry missing for $Asset"
    }

    $Actual = (Get-FileHash -Algorithm SHA256 -Path $BinTmp).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "click install: SHA-256 mismatch (expected $Expected, got $Actual)"
    }

    $Dest = Join-Path $InstallDir "click.exe"
    if (Test-Path $Dest) {
        Copy-Item -Force $Dest (Join-Path $CacheDir "click.rollback.exe")
        $OldHash = (Get-FileHash -Algorithm SHA256 -Path $Dest).Hash.ToLowerInvariant()
        Set-Content -NoNewline -Path (Join-Path $CacheDir "click.rollback.sha256") -Value $OldHash
    }
    Move-Item -Force $BinTmp $Dest

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath -or ($UserPath.Split(';') -notcontains $InstallDir)) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to your User PATH (restart your terminal if `click` is not found)."
    }

    Write-Host "Installed click $Tag to $Dest (verified SHA-256)"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
