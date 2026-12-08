@echo off
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cl /nologo /std:c++20 /EHsc /O2 /MD /Fe:A:\revers\_analysis\smbios_holder.exe /Fo:A:\revers\_analysis\ A:\revers\_analysis\smbios_holder.cpp
if errorlevel 1 exit /b 1
echo [+] HOLDER OK
