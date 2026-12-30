@echo off
rem Windows: double-click to open the panel. The first time it installs what it needs (about a minute).
setlocal
chcp 65001 >nul
cd /d "%~dp0"
set PYTHONDONTWRITEBYTECODE=1
set PYTHONUTF8=1
if "%ALLVISOR_DATA%"=="" (set "DATA=%USERPROFILE%\.allvisor") else (set "DATA=%ALLVISOR_DATA%")
set "VENV=%DATA%\venv"
set PY=
for %%v in (3.13 3.12 3.14 3.11) do if not defined PY (py -%%v -c "" >nul 2>nul && set "PY=py -%%v")
if not defined PY (python -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul && set "PY=python")
if not defined PY (
  echo Python 3.11 or later is needed: https://www.python.org/downloads/
  pause & exit /b 1
)
where ssh >nul 2>nul || (
  echo The OpenSSH client is needed. Settings, System, Optional features, OpenSSH Client.
  pause & exit /b 1
)
fc /b requirements.txt "%VENV%\installed.txt" >nul 2>nul && goto run
echo Preparing the panel...
if not exist "%DATA%" mkdir "%DATA%"
%PY% -m venv --clear "%VENV%" || (echo The Python environment could not be created. & pause & exit /b 1)
"%VENV%\Scripts\python.exe" -m pip install -q --disable-pip-version-check --only-binary=:all: -r requirements.txt || (echo It could not be installed. Check the internet connection. & pause & exit /b 1)
copy /y requirements.txt "%VENV%\installed.txt" >nul
:run
"%VENV%\Scripts\python.exe" -m app %*
if errorlevel 1 pause
