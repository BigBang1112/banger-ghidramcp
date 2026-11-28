@echo off
rem Builds fixture.exe + fixture.pdb (x64, MSVC). Run from any directory.
rem Requires Visual Studio with the C++ workload; set VCVARS to override the vcvars64.bat path.
setlocal
if not defined VCVARS set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%" >nul || exit /b 1
cd /d "%~dp0"
cl /nologo /EHsc /O1 /Zi /GS- /MD /std:c++17 fixture.cpp /Fe:fixture.exe /Fd:fixture-compile.pdb ^
   /link /DEBUG:FULL /PDB:fixture.pdb /INCREMENTAL:NO /OPT:REF /OPT:NOICF || exit /b 1
del /q fixture.obj fixture-compile.pdb 2>nul
