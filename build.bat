@echo off
rem Build IDMPatch with MinGW-w64 g++. No CMake, no make needed.
rem Usage: build.bat            (release)
rem        build.bat debug      (debug, -g -O0)
setlocal

set GCC=C:\gcc\bin
set CXX=%GCC%\g++.exe
set WINDRES=%GCC%\windres.exe
set CXXFLAGS=-std=c++17 -Wall -Wextra -municode -static -static-libgcc -static-libstdc++
set LIBS=-ladvapi32

if /i "%~1"=="debug" (
    set CXXFLAGS=%CXXFLAGS% -g -O0
) else (
    set CXXFLAGS=%CXXFLAGS% -O2 -s
)

if not exist "%CXX%" (
    echo g++ not found at %CXX%
    exit /b 1
)

echo [1/3] compiling manifest resource
"%WINDRES%" -I. IDMPatch.rc -O coff -o IDMPatch.res.o
if errorlevel 1 exit /b 1

echo [2/3] compiling IDMPatch.cpp
"%CXX%" %CXXFLAGS% -c IDMPatch.cpp -o IDMPatch.o
if errorlevel 1 exit /b 1

echo [3/3] linking IDMPatch.exe
"%CXX%" %CXXFLAGS% IDMPatch.o IDMPatch.res.o %LIBS% -o IDMPatch.exe
if errorlevel 1 exit /b 1

del /q IDMPatch.o IDMPatch.res.o 2>nul
echo built: IDMPatch.exe
