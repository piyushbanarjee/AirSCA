@echo off
rem =============================================================================
rem  AirSCA - First-Run Setup Script (Windows / cmd.exe)
rem
rem  Run this once after a clean Git clone to:
rem    1. Generate a secure 64-character JWT_SECRET
rem    2. Create .env from .env.example (if .env does not already exist)
rem    3. Inject the generated JWT_SECRET into the new .env
rem    4. Initialise the database schema (tables only, no admin user)
rem
rem  After this script completes, create your admin account with:
rem    python scripts\create_admin.py
rem =============================================================================
setlocal EnableExtensions EnableDelayedExpansion

set "ROOT=%~dp0"
rem Strip trailing backslash
if "%ROOT:~-1%"=="\" set "ROOT=%ROOT:~0,-1%"

pushd "%ROOT%" || goto :nodir
echo [AirSCA setup] Project root: "%ROOT%"

rem ---- locate a Python interpreter -------------------------------------------
set "BASEPY="
py -3 -c "import sys" >nul 2>&1
if not errorlevel 1 set "BASEPY=py -3"
if not defined BASEPY (
  python -c "import sys" >nul 2>&1
  if not errorlevel 1 set "BASEPY=python"
)
if not defined BASEPY (
  echo [AirSCA setup] ERROR: no Python interpreter found on PATH.
  goto :fail
)
echo [AirSCA setup] Python interpreter: %BASEPY%

rem ---- virtual environment ---------------------------------------------------
if not exist "%ROOT%\.venv\Scripts\python.exe" (
  echo [AirSCA setup] Creating the virtual environment in "%ROOT%\.venv"
  %BASEPY% -m venv "%ROOT%\.venv"
  if errorlevel 1 goto :fail
) else (
  echo [AirSCA setup] Reusing the virtual environment in "%ROOT%\.venv"
)

set "VPY=%ROOT%\.venv\Scripts\python.exe"
if not exist "%VPY%" (
  echo [AirSCA setup] ERROR: "%VPY%" is missing after venv creation.
  goto :fail
)
call "%ROOT%\.venv\Scripts\activate.bat"
if errorlevel 1 goto :fail

rem ---- dependencies ----------------------------------------------------------
if exist "%ROOT%\wheelhouse" (
  echo [AirSCA setup] Installing offline dependencies from wheelhouse\
  "%VPY%" -m pip install --disable-pip-version-check --no-index --find-links="%ROOT%\wheelhouse" -q -r "%ROOT%\requirements.txt"
) else (
  echo [AirSCA setup] Installing dependencies from requirements.txt
  "%VPY%" -m pip install --disable-pip-version-check -q -r "%ROOT%\requirements.txt"
)
if errorlevel 1 goto :fail

rem ---- generate JWT_SECRET ---------------------------------------------------
echo [AirSCA setup] Generating a secure 64-character JWT_SECRET
"%VPY%" -c "import secrets; print(secrets.token_hex(32))" > "%TEMP%\airsca_secret.tmp"
if errorlevel 1 goto :fail
set /p JWT_SECRET=<"%TEMP%\airsca_secret.tmp"
del "%TEMP%\airsca_secret.tmp" >nul 2>&1
if not defined JWT_SECRET (
  echo [AirSCA setup] ERROR: JWT_SECRET generation failed.
  goto :fail
)
echo [AirSCA setup] JWT_SECRET generated ^(64 hex characters^)

rem ---- create .env from .env.example -----------------------------------------
if exist "%ROOT%\.env" (
  echo [AirSCA setup] Using the existing .env ^(JWT_SECRET will NOT be overwritten^)
) else (
  if not exist "%ROOT%\.env.example" (
    echo [AirSCA setup] ERROR: neither .env nor .env.example exists.
    goto :fail
  )
  echo [AirSCA setup] Copying .env.example ^-^> .env
  copy /y "%ROOT%\.env.example" "%ROOT%\.env" >nul
  if errorlevel 1 goto :fail

  rem Replace the JWT_SECRET placeholder line using Python (avoids sed dependency)
  "%VPY%" -c ^
    "import re, sys; p='%ROOT%\\.env'.replace('\\\\','\\'); t=open(p).read(); open(p,'w').write(re.sub(r'^JWT_SECRET=.*','JWT_SECRET=%JWT_SECRET%',t,flags=re.MULTILINE))"
  if errorlevel 1 (
    echo [AirSCA setup] WARNING: could not auto-inject JWT_SECRET; set it manually in .env
  ) else (
    echo [AirSCA setup] JWT_SECRET written to .env
  )
)

rem ---- initialise the database schema ----------------------------------------
set "PYTHONPATH=%ROOT%"
echo [AirSCA setup] Initialising the database schema ^(no admin user created^)
"%VPY%" "%ROOT%\scripts\init_db.py"
if errorlevel 1 goto :fail

echo.
echo   Setup complete!
echo.
echo   Next step - create your admin account:
echo     python scripts\create_admin.py
echo.
echo   Then start the server:
echo     scripts\run.bat
echo.

popd
endlocal
exit /b 0

:nodir
echo [AirSCA setup] ERROR: could not enter the project root.
endlocal
exit /b 1

:fail
echo.
echo [AirSCA setup] SETUP FAILED. Fix the error above and run this script again.
popd
endlocal
exit /b 1

