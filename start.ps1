# One-command Windows startup script for Air-UPI (Team PayPals)
param(
    [int]$Port = 5001,
    [string]$HostAddr = "127.0.0.1"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

if (-not (Test-Path ".\.venv\Scripts\python.exe")) {
    Write-Host "[Air-UPI] Creating Python virtual environment..." -ForegroundColor Cyan
    python -m venv .venv
    & ".\.venv\Scripts\python.exe" -m pip install Flask==3.1.3 Werkzeug==3.1.9 cryptography==50.0.2 "requests>=2.32.0"
}

if (-not $env:AIRUPI_SECRET_KEY -or $env:AIRUPI_SECRET_KEY.Length -lt 32) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:AIRUPI_SECRET_KEY = [System.BitConverter]::ToString($bytes).Replace("-", "").ToLower()
    Write-Host "[Air-UPI] Generated ephemeral AIRUPI_SECRET_KEY for this session." -ForegroundColor Yellow
}

if (-not $env:AIRUPI_INITIAL_BALANCE) {
    $env:AIRUPI_INITIAL_BALANCE = "10000"
}

Write-Host "[Air-UPI] Starting server on http://${HostAddr}:${Port} ..." -ForegroundColor Green
& ".\.venv\Scripts\python.exe" -m flask --app server run --host $HostAddr --port $Port
