#!/bin/bash
# Compila l'app della barra dei menu e la mette nella cartella del progetto,
# accanto a src/: l'app trova i programmi Wi-Fi partendo dalla propria posizione.
set -euo pipefail
cd "$(dirname "$0")"
APP="../Wi-Fi AX1800.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
swiftc -swift-version 5 -parse-as-library -O AICWifi.swift -o "$APP/Contents/MacOS/WiFiAX1800"
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Wi-Fi AX1800</string>
  <key>CFBundleDisplayName</key><string>Wi-Fi AX1800</string>
  <key>CFBundleIdentifier</key><string>local.wifi-ax1800</string>
  <key>CFBundleExecutable</key><string>WiFiAX1800</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <!-- solo barra dei menu, niente icona nel Dock -->
  <key>LSUIElement</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>Serve per chiedere la password del Mac quando la chiavetta deve accedere all'USB.</string>
</dict></plist>
EOF
codesign --force --sign - "$APP" >/dev/null 2>&1 || true
echo "creata: $APP"
