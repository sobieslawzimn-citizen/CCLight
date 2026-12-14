@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\dev-sign-and-pack.ps1"
set EXITCODE=%ERRORLEVEL%
echo.
if %EXITCODE% EQU 0 (
    echo [OK] Build, podpis i paczka Portable zakonczone pomyslnie.
) else (
    echo [BLAD] Skrypt zakonczyl sie kodem %EXITCODE%.
)
pause
exit /b %EXITCODE%
