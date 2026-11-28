@echo off
rem Builds two versions of the fixture (x64, MSVC) for the integration tests:
rem   fixture.exe    + fixture.pdb      (v1)
rem   fixture_v2.exe + fixture_v2.pdb   (v2: -DV2, see the #ifdef V2 blocks in fixture.cpp)
rem Run from any directory. Needs Visual Studio (any edition) with the C++ workload; it is
rem found with vswhere. Set VCVARS to the full path of vcvars64.bat to override.
setlocal
if not defined VCVARS call :find_vcvars
if not defined VCVARS (
  echo Could not find vcvars64.bat. Install Visual Studio with C++ tools, or set VCVARS. 1>&2
  exit /b 1
)
call "%VCVARS%" >nul || exit /b 1
cd /d "%~dp0"
set CFLAGS=/nologo /EHsc /O1 /Zi /GS- /MD /std:c++17
set LFLAGS=/DEBUG:FULL /INCREMENTAL:NO /OPT:REF /OPT:NOICF
cl %CFLAGS% fixture.cpp /Fe:fixture.exe /Fo:fixture.obj /Fd:fixture-compile.pdb /link %LFLAGS% /PDB:fixture.pdb || exit /b 1
cl %CFLAGS% /DV2 fixture.cpp /Fe:fixture_v2.exe /Fo:fixture_v2.obj /Fd:fixture_v2-compile.pdb /link %LFLAGS% /PDB:fixture_v2.pdb || exit /b 1
del /q *.obj fixture-compile.pdb fixture_v2-compile.pdb 2>nul
exit /b 0

:find_vcvars
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" exit /b 0
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find VC\Auxiliary\Build\vcvars64.bat`) do set "VCVARS=%%i"
exit /b 0
