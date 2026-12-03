@echo off
echo ========================================
echo   ChatRoom 桌面端构建脚本 (Windows)
echo ========================================
echo.

echo [1/2] 正在安装依赖...
call npm install

echo.
echo [2/2] 开始构建 Windows 安装包...
call npx electron-builder --win

echo.
echo ========================================
echo   构建完成!
echo   安装包位于 dist-desktop 目录
echo ========================================
pause