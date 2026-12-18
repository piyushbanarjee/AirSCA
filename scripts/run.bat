@echo off
rem ============================================================================
rem  AirSCA - one-command launch (Windows / cmd.exe)
rem
rem  Creates .venv when absent, installs the pinned dependencies, copies
rem  .env.example to .env when absent (the DATABASE_URL in it is already
rem  correct), initialises the PostgreSQL schema, then serves the application
rem  on http://127.0.0.1:8000/. Every step is checked: a failure is reported
rem  instead of launching a broken server.
rem ============================================================================
setlocal EnableExtensions

set "ROOT=%~dp0.."
pushd "%ROOT%" || goto :nodir
set "ROOT=%CD%"

echo [AirSCA] project root: "%ROOT%"

rem ---- locate a Python interpreter -------------------------------------------
set "BASEPY="
py -3 -c "import sys" >nul 2>&1
if not errorlevel 1 set "BASEPY=py -3"
if not defined BASEPY (
  python -c "import sys" >nul 2>&1
  if not errorlevel 1 set "BASEPY=python"
)
if not defined BASEPY (
  echo [AirSCA] ERROR: no Python interpreter found on PATH ^(tried "py -3" and "python"^).
  goto :fail
)
echo [AirSCA] interpreter: %BASEPY%

rem ---- virtual environment ---------------------------------------------------
if not exist "%ROOT%\.venv\Scripts\python.exe" (
  echo [AirSCA] creating the virtual environment in "%ROOT%\.venv"
  %BASEPY% -m venv "%ROOT%\.venv"
  if errorlevel 1 goto :fail
) else (
  echo [AirSCA] reusing the virtual environment in "%ROOT%\.venv"
)

set "VPY=%ROOT%\.venv\Scripts\python.exe"
if not exist "%VPY%" (
  echo [AirSCA] ERROR: "%VPY%" is missing after venv creation.
  goto :fail
)
call "%ROOT%\.venv\Scripts\activate.bat"
if errorlevel 1 goto :fail

rem ---- dependencies ----------------------------------------------------------
if exist "%ROOT%\wheelhouse" (
  echo [AirSCA] installing offline dependencies from "%ROOT%\wheelhouse"
  "%VPY%" -m pip install --disable-pip-version-check --no-index --find-links="%ROOT%\wheelhouse" -r "%ROOT%\requirements.txt"
) else (
  echo [AirSCA] installing dependencies from "%ROOT%\requirements.txt"
  "%VPY%" -m pip install --disable-pip-version-check -r "%ROOT%\requirements.txt"
)
if errorlevel 1 goto :fail

rem ---- environment file ------------------------------------------------------
if not exist "%ROOT%\.env" (
  if not exist "%ROOT%\.env.example" (
    echo [AirSCA] ERROR: neither ".env" nor ".env.example" exists.
    goto :fail
  )
  echo [AirSCA] copying ".env.example" to ".env"
  copy /y "%ROOT%\.env.example" "%ROOT%\.env" >nul
  if errorlevel 1 goto :fail
) else (
  echo [AirSCA] using the existing ".env"
)

rem ---- schema and seed data --------------------------------------------------
set "PYTHONPATH=%ROOT%"
echo [AirSCA] initialising the database schema
"%VPY%" "%ROOT%\scripts\init_db.py"
if errorlevel 1 goto :fail

rem ---- serve -----------------------------------------------------------------
echo [AirSCA] starting uvicorn on http://127.0.0.1:8000/  ^(Ctrl+C to stop^)
"%VPY%" -m uvicorn api.main:app --host 127.0.0.1 --port 8000
if errorlevel 1 goto :fail

popd
endlocal
exit /b 0

:nodir
echo [AirSCA] ERROR: could not enter the project root "%~dp0..".
endlocal
exit /b 1

:fail
echo.
echo [AirSCA] STARTUP FAILED. The step above returned a non-zero exit code; the
echo [AirSCA] server was NOT started. Fix the reported problem and run this
echo [AirSCA] script again.
popd
endlocal
exit /b 1
