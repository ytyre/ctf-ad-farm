@echo off
setlocal
pushd "%~dp0"
set "PATH=%~dp0tools\bin;%~dp0.venv\Scripts;%PATH%"
".venv\Scripts\python.exe" -m farm %*
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
