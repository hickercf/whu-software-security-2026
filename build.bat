@echo off
setlocal
cd /d "%~dp0"
set "VCVARS=C:\Program Files\Microsoft Visual Studio\vs py\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%" >nul 2>nul
if errorlevel 1 (
    echo [错误] 未找到 Visual Studio 2022 Community x64 编译环境，请修改脚本顶部的 vcvars64.bat 路径。
    exit /b 1
)

if not exist build\obj mkdir build\obj
if not exist bin\x64 mkdir bin\x64

set CXX_FLAGS=/nologo /W4 /WX /EHsc /std:c++17 /utf-8 /MT /DUNICODE /D_UNICODE /I src\Common /I src\Agent /I src\Guard /I third_party\minhook\include
set COMMON_LIBS=user32.lib gdi32.lib shell32.lib comctl32.lib comdlg32.lib advapi32.lib ws2_32.lib

echo [1/13] Common 静态对象...
cl %CXX_FLAGS% /c src\Common\net_utils.cpp /Fo:build\obj\net_utils.obj
if errorlevel 1 exit /b 1
cl %CXX_FLAGS% /c src\Agent\file_browser.cpp /Fo:build\obj\file_browser.obj
if errorlevel 1 exit /b 1
cl %CXX_FLAGS% /c src\Agent\proc_manager.cpp /Fo:build\obj\proc_manager.obj
if errorlevel 1 exit /b 1

echo [2/13] Agent.exe (P0 + P1 + V1/V2 原生路径)...
cl %CXX_FLAGS% src\Agent\main.cpp src\Agent\mod_screen.cpp src\Agent\mod_keylog.cpp ^
    src\Agent\mod_v2_native.cpp src\Agent\guard_bridge.cpp ^
    build\obj\net_utils.obj build\obj\file_browser.obj build\obj\proc_manager.obj ^
    /Fe:bin\x64\Agent.exe /Fo:build\obj\agent_main.obj /link /SUBSYSTEM:WINDOWS ^
    ws2_32.lib user32.lib gdi32.lib shell32.lib comctl32.lib comdlg32.lib advapi32.lib ^
    gdiplus.lib d3d11.lib dxgi.lib ole32.lib
if errorlevel 1 exit /b 1

echo [3/13] Guard.exe (管道裁决 + 自动注入)...
cl %CXX_FLAGS% src\Guard\main.cpp src\Guard\injector.cpp build\obj\net_utils.obj ^
    /Fe:bin\x64\Guard.exe /Fo:build\obj\guard_main.obj /link /SUBSYSTEM:WINDOWS ^
    ws2_32.lib user32.lib gdi32.lib shell32.lib comctl32.lib comdlg32.lib advapi32.lib
if errorlevel 1 exit /b 1

echo [4/13] Controller.exe (CLI，含 P1 命令)...
cl %CXX_FLAGS% /I src\Agent src\Controller\main.cpp build\obj\net_utils.obj ^
    /Fe:bin\x64\Controller.exe /Fo:build\obj\ctrl_main.obj /link /SUBSYSTEM:CONSOLE ^
    ws2_32.lib advapi32.lib
if errorlevel 1 exit /b 1

echo [5/13] ControllerGui.exe (P0 Win32 GUI)...
cl %CXX_FLAGS% src\ControllerGui\main.cpp build\obj\net_utils.obj ^
    /Fe:bin\x64\ControllerGui.exe /Fo:build\obj\ctrl_gui_main.obj /link /SUBSYSTEM:WINDOWS ^
    ws2_32.lib user32.lib gdi32.lib comctl32.lib comdlg32.lib advapi32.lib
if errorlevel 1 exit /b 1

echo [6/13] MinHook 源码对象...
cl /nologo /O2 /MT /DNDEBUG /I third_party\minhook\include /I third_party\minhook\src /c ^
    third_party\minhook\src\buffer.c /Fo:build\obj\mh_buffer.obj
if errorlevel 1 exit /b 1
cl /nologo /O2 /MT /DNDEBUG /I third_party\minhook\include /I third_party\minhook\src /c ^
    third_party\minhook\src\hook.c /Fo:build\obj\mh_hook.obj
if errorlevel 1 exit /b 1
cl /nologo /O2 /MT /DNDEBUG /I third_party\minhook\include /I third_party\minhook\src /c ^
    third_party\minhook\src\trampoline.c /Fo:build\obj\mh_trampoline.obj
if errorlevel 1 exit /b 1
cl /nologo /O2 /MT /DNDEBUG /I third_party\minhook\include /I third_party\minhook\src /c ^
    third_party\minhook\src\hde\hde32.c /Fo:build\obj\mh_hde32.obj
if errorlevel 1 exit /b 1
cl /nologo /O2 /MT /DNDEBUG /I third_party\minhook\include /I third_party\minhook\src /c ^
    third_party\minhook\src\hde\hde64.c /Fo:build\obj\mh_hde64.obj
if errorlevel 1 exit /b 1

echo [7/13] GuardHookDll.dll (V1 高层 API / V2 ntdll + DXGI + RawInput)...
cl %CXX_FLAGS% /LD src\GuardHookDll\dllmain.cpp src\GuardHookDll\hooks.cpp ^
    build\obj\mh_buffer.obj build\obj\mh_hook.obj build\obj\mh_trampoline.obj ^
    build\obj\mh_hde32.obj build\obj\mh_hde64.obj ^
    /Fe:bin\x64\GuardHookDll.dll /Fo:build\obj\guardhook.obj /link /DLL ^
    ntdll.lib dxgi.lib d3d11.lib user32.lib gdi32.lib kernel32.lib advapi32.lib
if errorlevel 1 exit /b 1

echo [8/13] KeyHookDll.dll (V1 低层键盘钩子回调模块)...
cl %CXX_FLAGS% /LD src\Agent\KeyHookDll\keyhook.cpp /Fe:bin\x64\KeyHookDll.dll ^
    /Fo:build\obj\keyhook.obj /link /DLL user32.lib
if errorlevel 1 exit /b 1

echo [9/13] 文件管理单元测试...
cl %CXX_FLAGS% /I tests tests\test_p0_file_mgmt.cpp src\Agent\file_browser.cpp ^
    /Fe:bin\x64\test_p0_file_mgmt.exe /Fo:build\obj\test_p0_file_mgmt.obj ^
    /link /SUBSYSTEM:CONSOLE advapi32.lib
if errorlevel 1 exit /b 1

echo [10/13] 构建完成，产物在 bin\x64
dir /b bin\x64\*.exe bin\x64\*.dll
echo.
echo 运行验证: bin\x64\test_p0_file_mgmt.exe
echo Guard Hook 演示: 先启动 Agent.exe，再启动 Guard.exe --inject ^<Agent PID^> --hook-mode v1^|v2
exit /b 0
