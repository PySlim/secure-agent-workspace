# Installs ws, the secure-agent-workspace launcher, on Windows: downloads ws.exe from a GitHub release, checks it against
# the release's SHA256SUMS, puts it in %LOCALAPPDATA%\Programs\ws and adds that folder to the user's PATH (no admin).
#
#   irm https://github.com/__WS_REPO__/releases/latest/download/install.ps1 | iex
#
# Variables: $env:WS_VERSION = "0.4.0" (default: the latest release) · $env:WS_INSTALL_DIR = "C:\path"
#            $env:WS_RELEASE_URL = "https://…" (where the assets are; default: the release on GitHub)
#
# The checksum guards against a broken or truncated download. It comes from the same release, so it does not
# protect against a release that was itself tampered with. ws.exe is not signed yet: SmartScreen may warn about it.
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$repo = "__WS_REPO__"
$dir = if ($env:WS_INSTALL_DIR) { $env:WS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\ws" }

switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { $arch = "amd64" }
    "ARM64" { $arch = "arm64" }
    default { throw "install.ps1: unsupported architecture $($env:PROCESSOR_ARCHITECTURE)" }
}

if ($env:WS_RELEASE_URL) {
    $base = $env:WS_RELEASE_URL
} elseif ($env:WS_VERSION) {
    $base = "https://github.com/$repo/releases/download/v$($env:WS_VERSION.TrimStart('v'))"
} else {
    $base = "https://github.com/$repo/releases/latest/download"
}

$asset = "ws-windows-$arch.exe"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ws-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Downloading $asset from $base"
    $exe = Join-Path $tmp "ws.exe"
    $sums = Join-Path $tmp "SHA256SUMS"
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $exe
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums

    $want = $null
    foreach ($line in Get-Content $sums) {
        $f = $line -split "\s+", 2
        if ($f.Count -eq 2 -and ($f[1] -eq $asset -or $f[1] -eq "*$asset")) { $want = $f[0].ToLower(); break }
    }
    if (-not $want) { throw "install.ps1: $asset is not listed in SHA256SUMS" }
    $got = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLower()
    if ($got -ne $want) { throw "install.ps1: checksum mismatch for $asset (expected $want, got $got): not installed" }

    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Move-Item -Force $exe (Join-Path $dir "ws.exe")
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
# Empty entries (a PATH ending in ";" or with ";;") are dropped, so joining never leaves ";;" behind.
$parts = @(if ($userPath) { $userPath -split ";" | Where-Object { $_.Trim() } })
if (@($parts | ForEach-Object { $_.TrimEnd("\") }) -notcontains $dir.TrimEnd("\")) {
    [Environment]::SetEnvironmentVariable("Path", ((@($parts) + $dir) -join ";"), "User")
    $env:Path = "$env:Path;$dir"
    Write-Host "Added $dir to your PATH (open a new terminal for other windows to see it)"
}
& (Join-Path $dir "ws.exe") version
# Same order as the README. Over an existing setup the next step is setting up this version's images instead.
$config = if ($env:WS_CONFIG) { $env:WS_CONFIG } else {
    $base = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME ".config" }
    Join-Path $base "claude-ws\config"
}
if (Test-Path -LiteralPath $config -PathType Leaf) {
    Write-Host "Next: ws upgrade --apply   (downloads this version's images and recreates the executor and the proxy)"
} else {
    Write-Host "Next: ws doctor   (checks Podman and the podman machine, and says how to fix what is missing)"
    Write-Host "      ws init     (asks a few questions and downloads the images)"
}
