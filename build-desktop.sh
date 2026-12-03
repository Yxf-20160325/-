#!/bin/bash
echo "========================================"
echo "   ChatRoom 桌面端构建脚本 (macOS/Linux)"
echo "========================================"
echo ""

echo "[1/2] 正在安装依赖..."
npm install

echo ""
echo "[2/2] 开始构建..."
if [[ "$1" == "--win" ]]; then
    npx electron-builder --win
elif [[ "$1" == "--mac" ]]; then
    npx electron-builder --mac
else
    npx electron-builder --mac --win
fi

echo ""
echo "========================================"
echo "   构建完成!"
echo "   安装包位于 dist-desktop 目录"
echo "========================================"