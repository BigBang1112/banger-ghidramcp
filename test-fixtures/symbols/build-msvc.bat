@echo off
rem Builds two versions of the fixture (x64, MSVC) for the integration tests:
rem   fixture.exe    + fixture.pdb      (v1)
rem   fixture_v2.exe + fixture_v2.pdb   (v2: -DV2, see the #ifdef V2 blocks in fixture.cpp)
rem Run from any directory. Requires Visual Studio with the C++ workload; set VCVARS to
rem override the vcvars64.bat path.
setlocal
if not defined VCVARS set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%" >nul || exit /b 1
cd /d "%~dp0"
set CFLAGS=/nologo /EHsc /O1 /Zi /GS- /MD /std:c++17
set LFLAGS=/DEBUG:FULL /INCREMENTAL:NO /OPT:REF /OPT:NOICF
cl %CFLAGS% fixture.cpp /Fe:fixture.exe /Fo:fixture.obj /Fd:fixture-compile.pdb /link %LFLAGS% /PDB:fixture.pdb || exit /b 1
cl %CFLAGS% /DV2 fixture.cpp /Fe:fixture_v2.exe /Fo:fixture_v2.obj /Fd:fixture_v2-compile.pdb /link %LFLAGS% /PDB:fixture_v2.pdb || exit /b 1
del /q *.obj fixture-compile.pdb fixture_v2-compile.pdb 2>nul
