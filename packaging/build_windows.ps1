# Builds the Safety Checker installer for Windows.
# Needs: Python 3.10+ from python.org (tick "Add to PATH"),
#        Inno Setup 6.3 or newer (https://jrsoftware.org/isinfo.php),
#        an internet connection (downloads ExifTool, 7-Zip and the ClamAV information).
# Run from the project folder:
#   powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

python -m venv .venv-build
.\.venv-build\Scripts\python -m pip install --upgrade pip
.\.venv-build\Scripts\pip install -r requirements.txt pyinstaller pytest
.\.venv-build\Scripts\python -m pytest tests -q
.\.venv-build\Scripts\python packaging\fetch_tools.py windows
.\.venv-build\Scripts\pyinstaller packaging\safety_checker.spec --noconfirm

$iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
if (-not $iscc) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
if (-not (Test-Path $iscc)) { throw "Inno Setup 6 not found: install it from https://jrsoftware.org/isinfo.php" }
& $iscc packaging\windows_installer.iss
Write-Host "`nInstaller ready: dist\SafetyChecker-Setup-*.exe"
