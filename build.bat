@echo off
pushd "%~dp0"
%SystemRoot%\System32\chcp.com 65001 >nul
rem 一键打包：生成图标 -> PyInstaller 生成 exe -> Inno Setup 生成安装包
setlocal
set PY=C:\Users\Administrator\AppData\Local\Programs\Python\Python313\python.exe
set "ISCC=iscc"
where iscc >nul 2>nul
if errorlevel 1 set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"

echo [0/3] 生成应用图标...
%PY% assets\make_icon.py
%PY% assets\make_checkmark.py
if errorlevel 1 (echo 图标生成失败 & exit /b 1)

echo [1/3] PyInstaller 打包...
%PY% -m PyInstaller --noconfirm --clean --windowed --onedir --name GeChuan ^
  --icon assets\app.ico ^
  --manifest assets\app.manifest ^
  --exclude-module PySide6.QtQml ^
  --exclude-module PySide6.QtQuick ^
  --exclude-module PySide6.QtQuickWidgets ^
  --exclude-module PySide6.QtVirtualKeyboard ^
  --exclude-module PySide6.QtPdf ^
  --exclude-module PySide6.QtWebEngineCore ^
  --exclude-module PySide6.QtWebEngineWidgets ^
  --add-data "assets\app.ico;." ^
  --add-data "assets\checkmark.png;." ^
  --distpath dist --workpath build src\ipv6_tunnel_qt.py
if errorlevel 1 (echo PyInstaller 打包失败 & exit /b 1)

rem 清理 PyInstaller 仍可能带入、但源码未使用的 Qt 动态库
set QTDIR=dist\GeChuan\_internal\PySide6
del /q /f "%QTDIR%\Qt6Qml.dll" "%QTDIR%\Qt6QmlMeta.dll" "%QTDIR%\Qt6QmlModels.dll" "%QTDIR%\Qt6QmlWorkerScript.dll" "%QTDIR%\Qt6Quick.dll" "%QTDIR%\Qt6Pdf.dll" "%QTDIR%\Qt6VirtualKeyboard.dll" 2>nul

echo [2/3] Inno Setup 编译安装包...
"%ISCC%" installer\gechuan.iss
if errorlevel 1 (echo 安装包编译失败 & exit /b 1)

echo 完成，安装包位于 installer_output\
endlocal
