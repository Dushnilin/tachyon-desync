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

"%BIN%" run --mode system-proxy --port 7897 %*
set "RC=%errorlevel%"
if not "%RC%"=="0" pause
exit /b %RC%
