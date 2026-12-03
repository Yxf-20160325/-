#!/usr/bin/env bash
# 用 Xcode-beta + 你提供的 Ad Hoc 证书构建聊天室 IPA
# 用法: 在终端执行  bash /Users/test/Desktop/chatroom/build-ios-ipa.sh
set -e

XC="/Applications/Xcode-beta.app"
DEVELOPER_DIR="$XC/Contents/Developer"
export DEVELOPER_DIR
# 沙盒环境：重定向所有缓存到 /tmp，避免写入 ~/Library 失败
export TMPDIR=/tmp/xcode_tmp
export SWIFTPM_PACKAGE_REPOSITORY_CACHE=/tmp/swiftpm-repos
export CLANG_MODULE_CACHE_PATH=/tmp/clang-module-cache
export SWIFT_MODULE_CACHE=/tmp/swift-module-cache
mkdir -p /tmp/xcode_tmp /tmp/swiftpm-repos /tmp/clang-module-cache /tmp/swift-module-cache

PROJ="/Users/test/Desktop/chatroom/ios/App/App.xcodeproj"
CERT_DIR="/Users/test/Downloads/证书_00008101-001039E03A88001E 2"
P12="$CERT_DIR/证书文件.p12"
PROFILE="$CERT_DIR/描述文件.mobileprovision"
PROFILE_UUID="3c6cc20e-a3fe-41f3-a5ae-cb5b898878f7"
PROFILE_NAME="00008101-001039E03A88001EWVBUKZ"
TEAM="R7KYNP3649"
BUNDLE="app.emerald4093.cucumber5347"

KW="/tmp/cap_build.keychain-db"
KP="capbuild2026"

echo "==> [1] 准备签名钥匙串"
if [ ! -f "$KW" ]; then security create-keychain -p "$KP" "$KW"; fi
security unlock-keychain -p "$KP" "$KW"
# 原始 p12 用新版 OpenSSL 导出, macOS security 解析其 MAC 会失败 -> 用 LibreSSL 重新打包为兼容格式
openssl pkcs12 -in "$P12" -passin pass:1 -nodes -out /tmp/certkey.pem 2>/dev/null
openssl pkcs12 -export -in /tmp/certkey.pem -passout pass:"$KP" -out /tmp/repacked.p12 2>/dev/null
security import /tmp/repacked.p12 -k "$KW" -P "$KP" -T /usr/bin/codesign -T /usr/bin/productsign 2>/dev/null || true
# 导入 Apple WWDR 中间证书(补全信任链)
: > /tmp/wwdr_all.pem
for kc in /Library/Keychains/System.keychain ~/Library/Keychains/login.keychain-db; do
  security find-certificate -c "Apple Worldwide Developer Relations Certification Authority" -a -p "$kc" 2>/dev/null >> /tmp/wwdr_all.pem
done
security import /tmp/wwdr_all.pem -k "$KW" -T /usr/bin/codesign 2>/dev/null || true
security list-keychains -s "$KW" ~/Library/Keychains/login.keychain-db /Library/Keychains/System.keychain 2>/dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "$KP" "$KW" 2>/dev/null || true

echo "==> [2] 安装描述文件（沙盒环境下可能无法写入系统目录，此处跳过，改由 xcodebuild 直接指定）"
mkdir -p ~/Library/MobileDevice/Provisioning\ Profiles 2>/dev/null || true
cp "$PROFILE" ~/Library/MobileDevice/Provisioning\ Profiles/$PROFILE_UUID.mobileprovision 2>/dev/null || true

echo "==> [3] 修正工程 Bundle ID -> $BUNDLE"
sed -i '' "s/PRODUCT_BUNDLE_IDENTIFIER = com.chatroom.11;/PRODUCT_BUNDLE_IDENTIFIER = $BUNDLE;/g" "$PROJ/project.pbxproj"

echo "==> [4] 生成 export.plist (ad-hoc)"
cat > /tmp/export.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key><string>ad-hoc</string>
    <key>teamID</key><string>$TEAM</string>
    <key>signingStyle</key><string>manual</string>
    <key>provisioningProfiles</key>
    <dict><key>$BUNDLE</key><string>$PROFILE_NAME</string></dict>
    <key>stripSwiftSymbols</key><true/>
    <key>compileBitcode</key><false/>
</dict>
</plist>
PLIST

echo "==> [5] ARCHIVE"
mkdir -p /tmp/chatroom_build
env TMPDIR=/tmp/xcode_tmp SWIFTPM_PACKAGE_REPOSITORY_CACHE=/tmp/swiftpm-repos CLANG_MODULE_CACHE_PATH=/tmp/clang-module-cache SWIFT_MODULE_CACHE=/tmp/swift-module-cache xcodebuild -project "$PROJ" -scheme App -configuration Release -destination 'generic/platform=iOS' \
  -archivePath /tmp/chatroom_build/App.xcarchive \
  -derivedDataPath /tmp/chatroom_build/DerivedData \
  archive CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM=$TEAM CODE_SIGN_IDENTITY="iPhone Distribution: Edward C Duran (R7KYNP3649)" PROVISIONING_PROFILE=$PROFILE_UUID

echo "==> [6] EXPORT IPA (ad-hoc)"
xcodebuild -exportArchive -archivePath /tmp/chatroom_build/App.xcarchive \
  -exportPath /tmp/chatroom_build/IPA -exportOptionsPlist /tmp/export.plist

echo "==> [7] 拷贝到项目 apps/"
mkdir -p /Users/test/Desktop/chatroom/apps
cp /tmp/chatroom_build/IPA/*.ipa /Users/test/Desktop/chatroom/apps/
echo "=== 完成! IPA 位置: ==="
ls -la /Users/test/Desktop/chatroom/apps/*.ipa
