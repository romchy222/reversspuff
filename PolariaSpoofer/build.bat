@echo off
setlocal
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
if "%VSROOT%"=="" (
  echo [!] VS with VC tools not found
  exit /b 1
)
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
  echo [!] vcvars64.bat failed
  exit /b 1
)
set "ROOT=%~dp0"
set "ROOT=%ROOT:~0,-1%"

rem Clean stale objects so header changes (hookdll.h) are always picked up.
if exist "%ROOT%\obj" del /q "%ROOT%\obj\*.obj" >nul 2>&1
if not exist "%ROOT%\obj" mkdir "%ROOT%\obj"
if not exist "%ROOT%\bin" mkdir "%ROOT%\bin"

echo [i] Building EXE...
cl /nologo /std:c++20 /EHsc /O2 /W3 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /MD /D_CRT_SECURE_NO_WARNINGS ^
  /I "%ROOT%\include" ^
  /Fe:"%ROOT%\bin\PolariaSpoofer.exe" ^
  /Fo:"%ROOT%\obj\\" ^
  "%ROOT%\src\main.cpp" ^
  "%ROOT%\src\log.cpp" ^
  "%ROOT%\src\config.cpp" ^
  "%ROOT%\src\process.cpp" ^
  "%ROOT%\src\probe.cpp" ^
  "%ROOT%\src\smbios.cpp" ^
  "%ROOT%\src\disk.cpp" ^
  "%ROOT%\src\network.cpp" ^
  "%ROOT%\src\uefi.cpp" ^
  "%ROOT%\src\tpm.cpp" ^
  "%ROOT%\src\hookinject.cpp" ^
  /link /SUBSYSTEM:CONSOLE /OUT:"%ROOT%\bin\PolariaSpoofer.exe" ^
  kernel32.lib user32.lib advapi32.lib setupapi.lib iphlpapi.lib winhttp.lib crypt32.lib bcrypt.lib ncrypt.lib secur32.lib ws2_32.lib shlwapi.lib
if errorlevel 1 (
  echo [!] EXE BUILD FAILED
  exit /b 1
)
echo [+] EXE BUILD OK

echo [i] Building hook DLL...
cl /nologo /std:c++20 /EHsc /O2 /W3 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /MD /D_CRT_SECURE_NO_WARNINGS ^
  /I "%ROOT%\include" ^
  /LD ^
  /Fe:"%ROOT%\bin\PolariaHook.dll" ^
  /Fo:"%ROOT%\obj\hookdll_" ^
  "%ROOT%\src\hookdll.cpp" ^
  /link /DLL /OUT:"%ROOT%\bin\PolariaHook.dll" ^
  kernel32.lib user32.lib
if errorlevel 1 (
  echo [!] DLL BUILD FAILED
  exit /b 1
)
echo [+] DLL BUILD OK
exit /b 0