@echo off
chcp 65001 >nul
rem 一键打包：PyInstaller 生成 exe，Inno Setup 生成安装包
setlocal
set PY=python

echo [1/2] PyInstaller 打包...
%PY% -m PyInstaller --noconfirm --clean --windowed --onedir --name GeChuan ^
  --distpath dist --workpath build src\ipv6_tunnel_qt.py
if errorlevel 1 (echo PyInstaller 打包失败 & exit /b 1)

echo [2/2] Inno Setup 编译安装包...
iscc installer\gechuan.iss
if errorlevel 1 (echo 安装包编译失败 & exit /b 1)

echo 完成，安装包位于 installer_output\
endlocal
