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

echo === Состояние движка ===
"%BIN%" status %*
echo.
echo === Активные потоки ===
"%BIN%" flows %*
echo.
echo === Обученные домены ===
"%BIN%" domains %*
echo.
pause
