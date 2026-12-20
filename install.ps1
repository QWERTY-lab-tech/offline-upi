# One-line remote bootstrap for Air-UPI (Team PayPals) on Windows PowerShell.
# Usage:
#   irm https://raw.githubusercontent.com/QWERTY-lab-tech/offline-upi/phase2/i18n-security-audit/install.ps1 | iex
# Optional env vars: AIRUPI_DIR, AIRUPI_BRANCH, AIRUPI_REPO_URL, AIRUPI_ARCHIVE_URL, AIRUPI_PORT, AIRUPI_HOST, AIRUPI_NO_START=1

function Invoke-AirUpiInstall {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = "Stop"

    $repoUrl    = if ([Environment]::GetEnvironmentVariable("AIRUPI_REPO_URL")) { [Environment]::GetEnvironmentVariable("AIRUPI_REPO_URL") } else { "https://github.com/QWERTY-lab-tech/offline-upi.git" }
    $branch     = if ([Environment]::GetEnvironmentVariable("AIRUPI_BRANCH")) { [Environment]::GetEnvironmentVariable("AIRUPI_BRANCH") } else { "phase2/i18n-security-audit" }
    $archiveUrl = if ([Environment]::GetEnvironmentVariable("AIRUPI_ARCHIVE_URL")) { [Environment]::GetEnvironmentVariable("AIRUPI_ARCHIVE_URL") } else { "https://github.com/QWERTY-lab-tech/offline-upi/archive/refs/heads/$branch.zip" }
    $targetDir  = if ([Environment]::GetEnvironmentVariable("AIRUPI_DIR")) { [Environment]::GetEnvironmentVariable("AIRUPI_DIR") } else { Join-Path (Get-Location).Path "offline-upi" }
    $port       = if ([Environment]::GetEnvironmentVariable("AIRUPI_PORT")) { [int][Environment]::GetEnvironmentVariable("AIRUPI_PORT") } else { 5000 }
    $hostAddr   = if ([Environment]::GetEnvironmentVariable("AIRUPI_HOST")) { [Environment]::GetEnvironmentVariable("AIRUPI_HOST") } else { "127.0.0.1" }
    $noStart    = ([Environment]::GetEnvironmentVariable("AIRUPI_NO_START") -eq "1")

    if ((Test-Path -LiteralPath ".\server.py" -PathType Leaf) -and (Test-Path -LiteralPath ".\start.ps1" -PathType Leaf)) {
        $targetDir = (Get-Location).Path
        Write-Host "[Air-UPI] Using current repository directory: $targetDir" -ForegroundColor Cyan
    } elseif (Test-Path -LiteralPath $targetDir) {
        if (-not (Test-Path -LiteralPath (Join-Path $targetDir "server.py") -PathType Leaf)) {
            throw "Directory '$targetDir' already exists and is not an Air-UPI repo. Remove it or set `$env:AIRUPI_DIR to a different path."
        }
        Write-Host "[Air-UPI] Reusing existing directory: $targetDir" -ForegroundColor Cyan
        if ((Test-Path -LiteralPath (Join-Path $targetDir ".git")) -and (Get-Command git -ErrorAction SilentlyContinue)) {
            Write-Host "[Air-UPI] Checking for latest updates..." -ForegroundColor DarkGray
            & git -C $targetDir pull --ff-only
            if ($LASTEXITCODE -ne 0) {
                Write-Host "[Air-UPI] Skipping git pull (offline or local changes detected)." -ForegroundColor Yellow
            }
        }
    } else {
        if (Get-Command git -ErrorAction SilentlyContinue) {
            Write-Host "[Air-UPI] Cloning $repoUrl ($branch) into $targetDir ..." -ForegroundColor Cyan
            & git clone --depth 1 --branch $branch $repoUrl $targetDir
            if ($LASTEXITCODE -ne 0) {
                throw "git clone failed (exit code $LASTEXITCODE)."
            }
        } else {
            Write-Host "[Air-UPI] git not found; downloading source archive from GitHub..." -ForegroundColor Cyan
            $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("airupi-" + [System.Guid]::NewGuid().ToString("N"))
            $zipPath = Join-Path $tmpRoot "airupi.zip"
            $extractDir = Join-Path $tmpRoot "extracted"
            New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
            try {
                try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}
                Invoke-WebRequest -Uri $archiveUrl -OutFile $zipPath -UseBasicParsing
                Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
                $topDirs = @(Get-ChildItem -LiteralPath $extractDir -Directory)
                if ($topDirs.Count -ne 1) {
                    throw "Unexpected archive layout while extracting Air-UPI."
                }
                $parentDir = Split-Path -Parent $targetDir
                if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
                    New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
                }
                Move-Item -LiteralPath $topDirs[0].FullName -Destination $targetDir
            } finally {
                if (Test-Path -LiteralPath $tmpRoot) {
                    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }

    $startScript = Join-Path $targetDir "start.ps1"
    if (-not (Test-Path -LiteralPath $startScript -PathType Leaf)) {
        throw "Expected startup script not found at '$startScript'."
    }

    try {
        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue
    } catch {
        # Handled below via explicit fallback if Group Policy locks process execution policy.
    }

    $startArgs = @{ Port = $port; HostAddr = $hostAddr }
    if ($noStart) { $startArgs["NoStart"] = $true }

    try {
        & $startScript @startArgs
    } catch [System.Management.Automation.PSSecurityException] {
        $shellExe = (Get-Process -Id $PID).Path
        $cliArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $startScript, "-Port", "$port", "-HostAddr", $hostAddr)
        if ($noStart) { $cliArgs += "-NoStart" }
        & $shellExe @cliArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Air-UPI exited with code $LASTEXITCODE."
        }
    }
}

Invoke-AirUpiInstall
