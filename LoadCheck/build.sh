#!/usr/bin/env bash
set -euo pipefail
platform="${1:-iphoneos}"
dest="$2"
if [[ "$platform" == "iphoneos" ]]; then
  arch=arm64
  suffix=""
  module_suffix=""
  plist_platform=iPhoneOS
else
  arch="$(uname -m)"
  suffix="-simulator"
  module_suffix="-simulator"
  plist_platform=iPhoneSimulator
fi
app="$dest/PGMenuLoadCheck.app"
framework="$app/Frameworks/PGMenuKit.framework"
modules="$framework/Modules/PGMenuKit.swiftmodule"
sdk="$(xcrun --sdk "$platform" --show-sdk-path)"
mkdir -p "$modules"
cp LoadCheck/Info.plist "$app/Info.plist"
cp LoadCheck/FrameworkInfo.plist "$framework/Info.plist"
for f in "$app/Info.plist" "$framework/Info.plist"; do
  plutil -insert CFBundleSupportedPlatforms -json "[\"$plist_platform\"]" "$f"
  plutil -lint "$f"
done
xcrun --sdk "$platform" swiftc -sdk "$sdk" -target "$arch-apple-ios15.0$suffix" \
  -parse-as-library -O -emit-library -emit-module -module-name PGMenuKit \
  -emit-module-path "$modules/$arch-apple-ios$module_suffix.swiftmodule" \
  -Xlinker -install_name -Xlinker @rpath/PGMenuKit.framework/PGMenuKit \
  LoadCheck/Inspector.swift -o "$framework/PGMenuKit"
xcrun --sdk "$platform" swiftc -sdk "$sdk" -target "$arch-apple-ios15.0$suffix" \
  -parse-as-library -O -F "$app/Frameworks" -framework PGMenuKit \
  -Xlinker -rpath -Xlinker @executable_path/Frameworks \
  LoadCheck/Host.swift -o "$app/PGMenuLoadCheck"
rm -rf "$framework/Modules"
xcrun otool -L "$app/PGMenuLoadCheck" | grep '@rpath/PGMenuKit.framework/PGMenuKit'
xcrun lipo "$framework/PGMenuKit" -verify_arch "$arch"
if [[ "$platform" == "iphonesimulator" ]]; then
  codesign --force --sign - "$framework"
  codesign --force --sign - "$app"
fi
