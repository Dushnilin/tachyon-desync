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

set "TARGET=%~1"
if "%TARGET%"=="" (
    set /p "TARGET=Введите домен (например, example.com): "
)
if "%TARGET%"=="" (
    echo Домен не указан.
    pause
    exit /b 2
)

echo === Диагностика %TARGET% ===
"%BIN%" diagnose "%TARGET%"
echo.
echo === Зонд рецептов (--sweep --192k --ttl) ===
"%BIN%" probe "%TARGET%" --sweep --192k --ttl
echo.
pause
