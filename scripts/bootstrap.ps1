#requires -Version 5
# One-time / reproducible workspace bootstrap: Python venv + toolkit packages.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    python -m venv .venv
}
& ".venv\Scripts\python.exe" -m pip install --upgrade pip
& ".venv\Scripts\python.exe" -m pip install -r requirements.txt
& ".venv\Scripts\python.exe" -m pip list --format=freeze | Set-Content -Encoding UTF8 requirements.lock.txt
& ".venv\Scripts\python.exe" -m farm doctor
Write-Host "`nDone. Use: .\\ctf.cmd doctor   (or .venv\\Scripts\\python -m farm ...)"
