@echo off
setlocal EnableExtensions EnableDelayedExpansion

echo === EclipSec CLI Installer (Windows) ===

set "REPO_GIT_URL=git+https://github.com/EclipSec-Cybersecurity/eclipsec-cli.git"
set "REPO_ZIP_URL=https://github.com/EclipSec-Cybersecurity/eclipsec-cli/archive/refs/heads/main.zip"
set "BASE_DIR=%LOCALAPPDATA%\EclipSec"
set "VENV_DIR=%BASE_DIR%\cli-venv"
set "BIN_DIR=%BASE_DIR%\bin"
set "WRAPPER_BAT=%BIN_DIR%\eclipsec.bat"
REM Optional Base64-encoded eclipsec-link.json injected automatically by eclipsec.cl when logged in
set "ECLIPSEC_LINK_B64="

REM 1. Locate Python 3.9+
set "PY_CMD="
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
    if !errorlevel!==0 set "PY_CMD=py -3"
)
if not defined PY_CMD (
    where python >nul 2>nul
    if %errorlevel%==0 (
        python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
        if !errorlevel!==0 set "PY_CMD=python"
    )
)
if not defined PY_CMD (
    echo [ERROR] Python 3.9 or newer is required and was not found on PATH.
    echo         Download Python from https://www.python.org/downloads/ and check "Add Python to PATH".
    exit /b 1
)
echo [OK] Python found: %PY_CMD%

REM 2. Check Docker
where docker >nul 2>nul
if %errorlevel%==0 (
    echo [OK] Docker found.
) else (
    echo [WARN] Docker was not found on PATH. Install Docker Desktop to run local challenges.
)

REM 3. Create or update virtual environment
if not exist "%BASE_DIR%" mkdir "%BASE_DIR%"
if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo [INFO] Creating virtual environment at "%VENV_DIR%" ...
    %PY_CMD% -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        exit /b 1
    )
) else (
    echo [INFO] Updating existing virtual environment at "%VENV_DIR%" ...
)

set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
set "VENV_PIP=%VENV_DIR%\Scripts\pip.exe"
set "ECLIPSEC_EXE=%VENV_DIR%\Scripts\eclipsec.exe"

"%VENV_PY%" -m pip install --upgrade pip >nul
if errorlevel 1 (
    echo [ERROR] Failed to upgrade pip.
    exit /b 1
)

REM 4. Install eclipsec-cli (prefer git+https, fall back to zip if git is absent)
where git >nul 2>nul
if %errorlevel%==0 (
    echo [INFO] Installing eclipsec-cli from %REPO_GIT_URL% ...
    "%VENV_PIP%" install --upgrade "%REPO_GIT_URL%"
) else (
    echo [WARN] git not found; installing eclipsec-cli from GitHub archive ...
    "%VENV_PIP%" install --upgrade "%REPO_ZIP_URL%"
)
if errorlevel 1 (
    echo [ERROR] Failed to install eclipsec-cli.
    exit /b 1
)

REM 5. Write wrapper batch script in %LOCALAPPDATA%\EclipSec\bin\eclipsec.bat
if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"
(
    echo @echo off
    echo "%%LOCALAPPDATA%%\EclipSec\cli-venv\Scripts\eclipsec.exe" %%*
) > "%WRAPPER_BAT%"

REM 6. Safely add %LOCALAPPDATA%\EclipSec\bin to User PATH (avoiding setx 1024-char truncation)
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$binDir = [Environment]::ExpandEnvironmentVariables('%BIN_DIR%');" ^
  "$userPath = [Environment]::GetEnvironmentVariable('Path', 'User');" ^
  "if (-not $userPath) { $userPath = '' };" ^
  "$parts = $userPath -split ';' | Where-Object { $_ -ne '' };" ^
  "if ($parts -notcontains $binDir) {" ^
  "  $newPath = ($parts + $binDir) -join ';';" ^
  "  [Environment]::SetEnvironmentVariable('Path', $newPath, 'User');" ^
  "  Write-Host '[OK] Added' $binDir 'to User PATH.';" ^
  "} else {" ^
  "  Write-Host '[OK]' $binDir 'is already in User PATH.';" ^
  "}"
if errorlevel 1 (
    echo [WARN] Could not update User PATH automatically. Add "%BIN_DIR%" to PATH manually.
)
set "PATH=%BIN_DIR%;%PATH%"

echo [OK] Installed eclipsec to "%WRAPPER_BAT%".

REM 7. Auto-link embedded account credentials (or fallback to %USERPROFILE%\Downloads\eclipsec-link*.json)
if defined ECLIPSEC_LINK_B64 (
    echo [INFO] Authenticating EclipSec CLI with embedded account credentials ...
    set "TMP_LINK=%TEMP%\eclipsec-link-%RANDOM%-%RANDOM%.json"
    "%VENV_PY%" -c "import base64, os, pathlib; pathlib.Path(os.environ['TMP_LINK']).write_bytes(base64.b64decode(os.environ['ECLIPSEC_LINK_B64']))"
    if errorlevel 1 (
        echo [WARN] Could not decode embedded link payload. Run "eclipsec auth login" manually.
    ) else (
        "%ECLIPSEC_EXE%" auth link "!TMP_LINK!"
    )
    if exist "!TMP_LINK!" del /f /q "!TMP_LINK!" >nul 2>nul
) else (
    dir /b "%USERPROFILE%\Downloads\eclipsec-link*.json" >nul 2>nul
    if %errorlevel%==0 (
        echo [INFO] Found link file in Downloads. Linking account ...
        "%ECLIPSEC_EXE%" auth link
    ) else (
        echo [INFO] Run "eclipsec auth login" or "eclipsec auth link" to authenticate.
    )
)

echo === Done! Open a new terminal if "eclipsec" is not immediately recognized. ===
endlocal
