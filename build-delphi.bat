@echo off
rem Builds jevban.exe and jevban_test.exe with Delphi 12 or 13, and runs the tests.
rem Run it from a RAD Studio Command Prompt (rsvars.bat puts dcc32 and dcc64 on the PATH).
rem
rem   build-delphi.bat            Win32 and Win64
rem   build-delphi.bat win64      one of them
rem
rem Output: build\win32\ and build\win64\. Local models (mode = local) need the
rem 64-bit build and the llama.cpp DLLs next to jevban.exe; the 32-bit build has
rem the rules and the hosted deciders.
setlocal
cd /d "%~dp0"
set NS=System;System.Win;Winapi
set WHICH=%~1
if "%WHICH%"=="" set WHICH=all
if /I "%WHICH%"=="win32" goto win32
if /I "%WHICH%"=="win64" goto win64
if /I not "%WHICH%"=="all" (echo usage: build-delphi.bat [win32^|win64] & exit /b 2)

:win32
call :build dcc32 win32 || exit /b 1
if /I "%WHICH%"=="win32" goto done
:win64
call :build dcc64 win64 || exit /b 1
:done
echo build-delphi: all done
exit /b 0

:build
rem %1 = compiler, %2 = output folder
set OUT=build\%2
if not exist %OUT%\dcu mkdir %OUT%\dcu
echo === %1: jevban.exe
%1 -B -Q -CC -NS%NS% -U. -I. -E%OUT% -NU%OUT%\dcu jevban.dpr || exit /b 1
echo === %1: jevban_test.exe
%1 -B -Q -CC -NS%NS% -U. -I. -E%OUT% -NU%OUT%\dcu tests\jevban_test.dpr || exit /b 1
copy /y tests\sample_access.log %OUT%\ >nul
copy /y data\badpaths.txt %OUT%\ >nul
%OUT%\jevban_test.exe || exit /b 1
%OUT%\jevban.exe --test tests\sample_access.log --mode rules > %OUT%\test-run.txt 2>&1
findstr /c:"Ban 192.0.2.44" %OUT%\test-run.txt >nul || (type %OUT%\test-run.txt & echo FAIL: 192.0.2.44 not banned & exit /b 1)
echo %2: tests passed
exit /b 0
