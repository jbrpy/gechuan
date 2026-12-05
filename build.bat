@echo off
chcp 65001 >nul
rem 一键打包：生成图标 -> PyInstaller 生成 exe -> Inno Setup 生成安装包
setlocal
set PY=C:\Users\Administrator\AppData\Local\Programs\Python\Python313\python.exe

echo [0/3] 生成应用图标...
%PY% assets\make_icon.py
if errorlevel 1 (echo 图标生成失败 & exit /b 1)

echo [1/3] PyInstaller 打包...
%PY% -m PyInstaller --noconfirm --clean --windowed --onedir --name GeChuan ^
  --icon assets\app.ico ^
  --add-data "assets\app.ico;." ^
  --distpath dist --workpath build src\ipv6_tunnel_qt.py
if errorlevel 1 (echo PyInstaller 打包失败 & exit /b 1)

echo [2/3] Inno Setup 编译安装包...
iscc installer\gechuan.iss
if errorlevel 1 (echo 安装包编译失败 & exit /b 1)

echo 完成，安装包位于 installer_output\
endlocal
