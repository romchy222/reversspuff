@echo off
rem Проверка экспортов/заголовков Polaria (dumpbin)
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
set "ROOT=%~dp0"
set "ROOT=%ROOT:~0,-1%"
dumpbin /headers "%ROOT%\bin\PolariaHook.dll" | findstr /i "machine DLL entry"
dumpbin /headers "%ROOT%\bin\PolariaSpoofer.exe" | findstr /i "machine subsystem"
