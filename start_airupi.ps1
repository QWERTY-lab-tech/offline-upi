# Air-UPI One-Command Windows Startup Script (PowerShell 5.1 compatible)
# Preserves existing environment variables and never overwrites user config or DBs.
param(
    [switch]$DemoAccounts = $true,
    [switch]$Production = $false,
    [int]$Port = 5000
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

Write-Host "=== Air-UPI Startup ===" -ForegroundColor Yellow

# 1. Locate Python or create .venv if missing
$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    $SysPy = Get-Command python -ErrorAction SilentlyContinue
    if (-not $SysPy) {
        Write-Error "Python 3.10+ not found on PATH. Install Python and retry."
        exit 1
    }
    Write-Host "Creating virtual environment in .venv..."
    & $SysPy.Source -m venv .venv
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 2. Verify required runtime packages (install from requirements.txt only if missing)
& $VenvPy -c "import flask, werkzeug, cryptography" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing required dependencies from requirements.txt..."
    & $VenvPy -m pip install -r (Join-Path $RepoRoot "requirements.txt")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 3. Preserve existing AIRUPI_SECRET_KEY or generate an ephemeral session secret
if (-not $env:AIRUPI_SECRET_KEY -or $env:AIRUPI_SECRET_KEY.Length -lt 32) {
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $bytes = New-Object byte[] 32
    $rng.GetBytes($bytes)
    $env:AIRUPI_SECRET_KEY = ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    Write-Host "Generated ephemeral AIRUPI_SECRET_KEY for this session (not written to disk)." -ForegroundColor DarkGray
}

# 4. Safe defaults without overriding user-supplied values
if (-not $env:AIRUPI_INITIAL_BALANCE) { $env:AIRUPI_INITIAL_BALANCE = "10000" }
if ($Production) {
    $env:AIRUPI_ENV = "production"
    $env:AIRUPI_DEMO_ACCOUNTS = "0"
} else {
    if (-not $env:AIRUPI_ENV) { $env:AIRUPI_ENV = "development" }
    if (-not $env:AIRUPI_DEMO_ACCOUNTS) {
        $env:AIRUPI_DEMO_ACCOUNTS = if ($DemoAccounts) { "1" } else { "0" }
    }
}

Write-Host "Environment: $($env:AIRUPI_ENV) | Demo accounts: $($env:AIRUPI_DEMO_ACCOUNTS)"
Write-Host "Local access URL: http://localhost:$Port" -ForegroundColor Green
Write-Host "For two physical phones, expose over HTTPS (e.g. Cloudflare Tunnel) for camera & SW access." -ForegroundColor DarkGray

& $VenvPy -c "import server; server.init_sync_db(); server.app.run(host='0.0.0.0', port=$Port, debug=False)"
