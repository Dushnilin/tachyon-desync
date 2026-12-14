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

set "OUT=%~dp0adaptive_checkpoint.json"
if not "%~1"=="" set "OUT=%~1"

"%BIN%" checkpoint export "%OUT%"
echo.
"%BIN%" checkpoint status
echo.
pause
