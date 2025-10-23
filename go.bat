@echo off
echo ========================================
echo WFPFilterInspector - Compilation
echo ========================================

set SRC=WFPFilterInspector.cpp
set OUT=WFPFilterInspector.exe
set LIBS=comctl32.lib fwpuclnt.lib rpcrt4.lib user32.lib gdi32.lib

echo Compilation avec cl.exe (MSVC)...
cl.exe /nologo /EHsc /W4 /O2 /DUNICODE /D_UNICODE %SRC% /Fe:%OUT% /link %LIBS%

if %errorlevel% neq 0 (
    echo.
    echo Erreur de compilation!
    pause
    exit /b 1
)

echo.
echo Compilation reussie: %OUT%
echo.
echo IMPORTANT: Necessite droits administrateur pour FwpmEngineOpen0
echo.
pause
