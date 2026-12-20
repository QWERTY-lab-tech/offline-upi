# One-command Windows startup script for Air-UPI (Team PayPals)
param(
    [int]$Port = 0,
    [string]$HostAddr = "",
    [switch]$NoStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
Set-Location $scriptDir

function Find-Python310 {
    $candidates = @(
        @{ Exe = "python";  Args = @() },
        @{ Exe = "python3"; Args = @() },
        @{ Exe = "py";      Args = @("-3") }
    )
    foreach ($cand in $candidates) {
        $cmd = Get-Command $cand.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $prevEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = "Continue"
            & $cand.Exe @($cand.Args + @("-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)")) 2>$null
            if ($LASTEXITCODE -eq 0) {
                return $cand
            }
        } catch {
            continue
        } finally {
            $ErrorActionPreference = $prevEap
        }
    }
    return $null
}

function Load-DotEnv {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    foreach ($rawLine in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith("#")) { continue }
        if ($line.StartsWith("export ")) {
            $line = $line.Substring(7).Trim()
        }
        $eqIdx = $line.IndexOf("=")
        if ($eqIdx -lt 1) { continue }
        $key = $line.Substring(0, $eqIdx).Trim()
        if ($key -notmatch "^[A-Za-z_][A-Za-z0-9_]*$") { continue }
        $val = $line.Substring($eqIdx + 1).Trim()
        if ($val.Length -ge 2) {
            if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                $val = $val.Substring(1, $val.Length - 2)
            }
        }
        if ($null -eq [Environment]::GetEnvironmentVariable($key, "Process")) {
            [Environment]::SetEnvironmentVariable($key, $val, "Process")
        }
    }
}

$venvPython = Join-Path $scriptDir ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
    $py = Find-Python310
    if (-not $py) {
        throw "Python 3.10 or newer is required. Install Python from https://www.python.org/downloads/ and re-run."
    }
    Write-Host "[Air-UPI] Creating Python virtual environment..." -ForegroundColor Cyan
    & $py.Exe @($py.Args + @("-m", "venv", ".venv"))
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
        throw "Failed to create virtual environment in .venv (exit code $LASTEXITCODE)."
    }
}

$prevEap = $ErrorActionPreference
try {
    $ErrorActionPreference = "Continue"
    & $venvPython -c "import flask, werkzeug, cryptography, requests" 2>$null
    $depsExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEap
}
if ($depsExit -ne 0) {
    Write-Host "[Air-UPI] Installing runtime dependencies..." -ForegroundColor Cyan
    & $venvPython -m pip install --disable-pip-version-check Flask==3.1.3 Werkzeug==3.1.9 cryptography==50.0.2 "requests>=2.32.0"
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install Python dependencies (exit code $LASTEXITCODE)."
    }
}

Load-DotEnv -Path (Join-Path $scriptDir ".env")

if ($Port -le 0) {
    $envPort = [Environment]::GetEnvironmentVariable("AIRUPI_PORT", "Process")
    $Port = if ($envPort) { [int]$envPort } else { 5000 }
}
if (-not $HostAddr) {
    $envHost = [Environment]::GetEnvironmentVariable("AIRUPI_HOST", "Process")
    $HostAddr = if ($envHost) { $envHost } else { "127.0.0.1" }
}

$secretKey = [Environment]::GetEnvironmentVariable("AIRUPI_SECRET_KEY", "Process")
if (-not $secretKey -or $secretKey.Length -lt 32 -or $secretKey -eq "replace-with-a-random-32-plus-char-secret-key") {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    $env:AIRUPI_SECRET_KEY = [System.BitConverter]::ToString($bytes).Replace("-", "").ToLower()
    Write-Host "[Air-UPI] Generated ephemeral AIRUPI_SECRET_KEY for this session." -ForegroundColor Yellow
}

if (-not [Environment]::GetEnvironmentVariable("AIRUPI_INITIAL_BALANCE", "Process")) {
    $env:AIRUPI_INITIAL_BALANCE = "10000"
}

$displayHost = if ($HostAddr -eq "0.0.0.0") { "127.0.0.1" } else { $HostAddr }
if ($NoStart -or [Environment]::GetEnvironmentVariable("AIRUPI_NO_START", "Process") -eq "1") {
    Write-Host "[Air-UPI] Setup complete. Start anytime with: .\start.ps1 -Port $Port" -ForegroundColor Green
    return
}

Write-Host "[Air-UPI] Starting server on http://${displayHost}:${Port} (bound to ${HostAddr}) ..." -ForegroundColor Green
Write-Host "[Air-UPI] Press Ctrl+C to stop. Use -Port 5001 if port $Port is already in use." -ForegroundColor DarkGray
& $venvPython -m flask --app server run --host $HostAddr --port $Port
if ($LASTEXITCODE -ne 0) {
    throw "Air-UPI server exited with code $LASTEXITCODE."
}
