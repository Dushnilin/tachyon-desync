@echo off
chcp 65001 >nul
setlocal

set "BIN=%~dp0tachyon-desync-cli.exe"
if not exist "%BIN%" (
    for %%I in (tachyon-desync-cli.exe) do set "BIN=%%~$PATH:I"
)
if not exist "%BIN%" (
    echo Ошибка: tachyon-desync-cli.exe не найден рядом со скриптом и в PATH.
    pause
    exit /b 1
)

net session >nul 2>&1
if %errorlevel% neq 0 goto :elevate

"%BIN%" run --mode tun %*
set "RC=%errorlevel%"
if not "%RC%"=="0" pause
exit /b %RC%

:elevate
echo Запрос прав Администратора для запуска в режиме TUN...
set "TD_SCRIPT=%~f0"
set "TD_ARGS=%*"
powershell -NoProfile -Command "if ([string]::IsNullOrWhiteSpace($env:TD_ARGS)) { Start-Process -FilePath $env:TD_SCRIPT -Verb RunAs } else { Start-Process -FilePath $env:TD_SCRIPT -ArgumentList $env:TD_ARGS -Verb RunAs }"
exit /b %errorlevel%
