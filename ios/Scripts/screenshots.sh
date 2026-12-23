#!/bin/bash
# Raw App Store screenshots with the demo account: out/<locale>/<iphone|ipad>/<n>.png. Boots one simulator after the
# other. Runs on GitHub (.github/workflows/ios-screenshots.yml).
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-out}
bundle=de.mailcover.app
xcodegen generate --quiet
xcodebuild -project Mailcover.xcodeproj -scheme Mailcover -configuration Debug -sdk iphonesimulator \
  -destination 'generic/platform=iOS Simulator' -derivedDataPath build CODE_SIGNING_ALLOWED=NO -quiet build
app=$(find build/Build/Products -maxdepth 2 -name Mailcover.app | head -1)

shoot() { # device kind
  local udid
  udid=$(xcrun simctl create "shots-$2" "$1")
  xcrun simctl boot "$udid"
  xcrun simctl bootstatus "$udid" -b >/dev/null
  xcrun simctl ui "$udid" appearance light
  xcrun simctl status_bar "$udid" override --time 9:41 --batteryState charged --batteryLevel 100 --cellularBars 4 --wifiBars 3
  xcrun simctl install "$udid" "$app"
  for lang in en-US de-DE; do
    mkdir -p "$out/$lang/$2"
    local n=0
    for screen in "-demo" "-demo -new" "-demo -pull -tab pull" "-demo -tab account"; do
      n=$((n + 1))
      xcrun simctl terminate "$udid" $bundle 2>/dev/null || true
      # shellcheck disable=SC2086
      xcrun simctl launch "$udid" $bundle $screen -AppleLanguages "(${lang%-*})" -AppleLocale "${lang/-/_}" >/dev/null
      sleep $((n == 1 ? 25 : 12))
      xcrun simctl io "$udid" screenshot "$out/$lang/$2/$n.png"
    done
  done
  xcrun simctl shutdown "$udid"
}
shoot "iPhone 18 Pro Max" iphone
shoot "iPad Pro 13-inch (M5)" ipad
