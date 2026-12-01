#!/bin/bash
# Reloc 本地构建脚本（在 macOS 上运行）
# 用法:
#   ./scripts/build-ipa.sh              # 构建未签名 IPA
#   ./scripts/build-ipa.sh --clean      # 先清理再构建
#   TEAM_ID=XXXXXXXXXX ./scripts/build-ipa.sh --sign   # 用开发者证书签出可安装 IPA

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CONFIG="Release"
DO_CLEAN=0
DO_SIGN=0

for arg in "$@"; do
  case "$arg" in
    --clean) DO_CLEAN=1 ;;
    --sign)  DO_SIGN=1 ;;
    --debug) CONFIG="Debug" ;;
    *) echo "未知参数: $arg"; exit 1 ;;
  esac
done

echo "==> 环境检查"
command -v xcodebuild >/dev/null || { echo "缺少 Xcode，请先安装";  exit 1; }
command -v xcodegen   >/dev/null || { echo "缺少 xcodegen，请执行: brew install xcodegen"; exit 1; }
xcodebuild -version

echo "==> MFi 凭据检查"
MFI_DIR="Reloc/Resources/MFi"
if [ -f "$MFI_DIR/certificate.p7b" ] && [ -f "$MFI_DIR/identity.pk8" ]; then
  echo "    证书: $(stat -f%z "$MFI_DIR/certificate.p7b") 字节"
  echo "    私钥: $(stat -f%z "$MFI_DIR/identity.pk8") 字节"
else
  echo "    [警告] 缺少 MFi 凭据，产物可以安装但无法通过 0xAA00 鉴权，定位不会生效"
  echo "           需要: $MFI_DIR/certificate.p7b"
  echo "           需要: $MFI_DIR/identity.pk8"
  mkdir -p "$MFI_DIR"
fi

if [ "$DO_CLEAN" = "1" ]; then
  echo "==> 清理旧产物"
  rm -rf build Reloc.xcodeproj
fi

echo "==> 生成 Xcode 工程"
xcodegen generate

echo "==> 编译 ($CONFIG)"
if [ "$DO_SIGN" = "1" ]; then
  : "${TEAM_ID:?使用 --sign 时必须设置 TEAM_ID 环境变量}"
  xcodebuild build \
    -project Reloc.xcodeproj \
    -scheme Reloc \
    -configuration "$CONFIG" \
    -sdk iphoneos \
    -destination 'generic/platform=iOS' \
    -derivedDataPath build/DerivedData \
    -allowProvisioningUpdates \
    DEVELOPMENT_TEAM="$TEAM_ID" \
    CODE_SIGN_STYLE=Automatic
else
  xcodebuild build \
    -project Reloc.xcodeproj \
    -scheme Reloc \
    -configuration "$CONFIG" \
    -sdk iphoneos \
    -destination 'generic/platform=iOS' \
    -derivedDataPath build/DerivedData \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY=""
fi

APP_PATH="build/DerivedData/Build/Products/${CONFIG}-iphoneos/Reloc.app"
[ -d "$APP_PATH" ] || { echo "构建产物不存在: $APP_PATH"; exit 1; }

echo "==> 打包 IPA"
rm -rf build/Payload && mkdir -p build/Payload
ditto "$APP_PATH" build/Payload/Reloc.app
(cd build && zip -qry Reloc.ipa Payload)

echo "==> 完成"
echo "    IPA: $(pwd)/build/Reloc.ipa"
echo "    大小: $(du -h build/Reloc.ipa | cut -f1)"
echo "    版本: $(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP_PATH/Info.plist") ($(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$APP_PATH/Info.plist"))"
echo "    架构: $(lipo -info "$APP_PATH/Reloc" 2>/dev/null | sed 's/.*are: //')"
