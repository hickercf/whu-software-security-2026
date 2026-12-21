@echo off
setlocal
call "C:\Program Files\Microsoft Visual Studio\vs py\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo [ERROR] Failed to initialize Visual Studio 2022 x64 environment.
    exit /b 1
)

if not exist build\obj mkdir build\obj
if not exist bin\x64 mkdir bin\x64

set CXX_FLAGS=/nologo /W4 /WX /EHsc /std:c++17 /utf-8 /MT /I src\Common /I src\Agent

echo [1/7] Compiling Common\net_utils.cpp...
cl %CXX_FLAGS% /c src\Common\net_utils.cpp /Fo:build\obj\net_utils.obj
if errorlevel 1 exit /b 1

echo [2/7] Compiling Agent\file_browser.cpp...
cl %CXX_FLAGS% /c src\Agent\file_browser.cpp /Fo:build\obj\file_browser.obj
if errorlevel 1 exit /b 1

echo [3/7] Compiling Agent\proc_manager.cpp...
cl %CXX_FLAGS% /c src\Agent\proc_manager.cpp /Fo:build\obj\proc_manager.obj
if errorlevel 1 exit /b 1

echo [4/7] Building Guard.exe...
cl %CXX_FLAGS% src\Guard\main.cpp /Fe:bin\x64\Guard.exe /Fo:build\obj\guard_main.obj /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib shell32.lib
if errorlevel 1 exit /b 1

echo [5/7] Building Agent.exe...
cl %CXX_FLAGS% src\Agent\main.cpp build\obj\net_utils.obj build\obj\file_browser.obj build\obj\proc_manager.obj /Fe:bin\x64\Agent.exe /Fo:build\obj\agent_main.obj /link /SUBSYSTEM:WINDOWS ws2_32.lib user32.lib gdi32.lib shell32.lib
if errorlevel 1 exit /b 1

echo [6/7] Building Controller.exe...
cl %CXX_FLAGS% src\Controller\main.cpp build\obj\net_utils.obj /Fe:bin\x64\Controller.exe /Fo:build\obj\ctrl_main.obj /link /SUBSYSTEM:CONSOLE ws2_32.lib
if errorlevel 1 exit /b 1

echo [7/7] Building ControllerGui.exe...
cl %CXX_FLAGS% src\ControllerGui\main.cpp build\obj\net_utils.obj /Fe:bin\x64\ControllerGui.exe /Fo:build\obj\ctrl_gui_main.obj /link /SUBSYSTEM:WINDOWS ws2_32.lib user32.lib gdi32.lib comctl32.lib comdlg32.lib
if errorlevel 1 exit /b 1

echo [OK] All P0 binaries built in bin\x64\
dir /b bin\x64\*.exe
