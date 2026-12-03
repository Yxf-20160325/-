#!/bin/bash
echo "========================================"
echo "   清理 Electron 缓存"
echo "========================================"
rm -rf ~/.cache/electron
rm -rf ~/.cache/electron-builder
rm -rf ~/.electron

echo ""
echo "缓存清理完成！"
echo ""
echo "现在运行构建命令:"
echo "  npm run desktop:dev        # 开发模式运行"
echo "  npm run desktop:build:mac  # 构建 macOS"
echo ""
echo "如需帮助，请运行:"
echo "  npm run"