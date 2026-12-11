# ClipRoom One-Line Windows Installer
# Run in PowerShell:
#   irm https://raw.githubusercontent.com/Shadow0004/ClipRoom/main/install.ps1 | iex

$ErrorActionPreference = "Stop"
$Repo = "Shadow0004/ClipRoom"
$ApiUrl = "https://api.github.com/repos/$Repo/releases/latest"

Write-Host ""
Write-Host "  ClipRoom Installer" -ForegroundColor Green
Write-Host "  Checking latest release from github.com/$Repo ..." -ForegroundColor Gray

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {}

$Headers = @{
    "Accept"     = "application/vnd.github+json"
    "User-Agent" = "ClipRoom-Installer"
}

try {
    $Release = Invoke-RestMethod -Uri $ApiUrl -Headers $Headers -TimeoutSec 15
} catch {
    Write-Host "  Failed to reach GitHub Releases ($($_.Exception.Message))." -ForegroundColor Red
    Write-Host "  Check your internet connection or download manually from:" -ForegroundColor Yellow
    Write-Host "  https://github.com/$Repo/releases/latest" -ForegroundColor Cyan
    exit 1
}

$Version = $Release.tag_name
$Asset = $Release.assets | Where-Object { $_.name -match '-setup\.exe$' } | Select-Object -First 1
if (-not $Asset) {
    $Asset = $Release.assets | Where-Object { $_.name -match '\.exe$' } | Select-Object -First 1
}

if (-not $Asset) {
    Write-Host "  No Windows installer (.exe) was found in release $Version." -ForegroundColor Red
    Write-Host "  Opening release page instead: $($Release.html_url)" -ForegroundColor Yellow
    Start-Process $Release.html_url
    exit 1
}

$OutFile = Join-Path $env:TEMP $Asset.name
Write-Host "  Downloading ClipRoom $Version ($($Asset.name)) ..." -ForegroundColor Cyan

Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $OutFile -Headers @{ "User-Agent" = "ClipRoom-Installer" }

if (-not (Test-Path $OutFile)) {
    Write-Host "  Download failed: installer file not found." -ForegroundColor Red
    exit 1
}

Write-Host "  Launching ClipRoom $Version setup ..." -ForegroundColor Green
Start-Process -FilePath $OutFile -Wait

Write-Host "  ClipRoom $Version installation finished." -ForegroundColor Green
Write-Host ""
