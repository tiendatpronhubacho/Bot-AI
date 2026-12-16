#!/usr/bin/env bash
# resign.sh — ký lại IPA trên macOS (hoặc máy có ldid).
#   ./resign.sh <file.ipa> [identity]     identity mặc định "-" (ad-hoc)
set -euo pipefail
IPA="${1:?dùng: ./resign.sh <file.ipa> [identity]}"
IDENT="${2:--}"
WORK="$(mktemp -d)"
unzip -q "$IPA" -d "$WORK"
APP="$(/bin/ls -d "$WORK"/Payload/*.app | head -1)"
BUNDLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Info.plist")"
echo "[*] app=$APP bundle=$BUNDLE"
rm -rf "$APP/_CodeSignature"
find "$APP" -name CodeResources -delete
ENT="$(dirname "$0")/entitlements.plist"
if command -v ldid >/dev/null 2>&1; then
  BIN="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
  ldid -S"$ENT" "$APP/$BIN"
  echo "[+] ký bằng ldid"
else
  codesign --force --deep --sign "$IDENT" --entitlements "$ENT" --timestamp=none "$APP"
  codesign -dv --entitlements - "$APP" 2>&1 | head -20
  echo "[+] ký bằng codesign"
fi
OUT="${IPA%.ipa}-resigned.ipa"
(cd "$WORK" && zip -qry "$OUT" Payload)
echo "[+] xong: $OUT"
echo "    cài: ideviceinstaller -i $OUT   (hoặc AltStore / Sideloadly)"
