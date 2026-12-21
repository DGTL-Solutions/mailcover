#!/bin/zsh
# Builds mailcover for the App Store, signs it with an Apple Distribution certificate and uploads it to App Store
# Connect, where it appears in TestFlight. Headless: no Xcode account, no keychain, signing with rcodesign.
#   ASC_KEY_ID, ASC_ISSUER_ID   API key with role Admin or App Manager; key file ~/.appstoreconnect/private_keys/AuthKey_<id>.p8
#                               (both can sit in ~/.appstoreconnect/asc.env, which this script reads)
#   DIST_CERT_DIR               folder with dist.key + dist.pem of an Apple Distribution certificate of the team
#   BUILD_NUMBER                default: date +%Y%m%d%H%M; must grow with every upload
#   UPLOAD=0                    only build, sign and package: .build/AppStore/mailcover-<build>.ipa
# The app must already exist in App Store Connect (Apps › +) with this bundle ID: the API can't create apps.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f ~/.appstoreconnect/asc.env ]] && { set -a; source ~/.appstoreconnect/asc.env; set +a; }

: ${ASC_KEY_ID:?ASC_KEY_ID missing}
: ${ASC_ISSUER_ID:?ASC_ISSUER_ID missing}
: ${DIST_CERT_DIR:?DIST_CERT_DIR missing}
BUNDLE_ID=${BUNDLE_ID:-$(sed -nE 's/^ *MAILCOVER_BUNDLE_ID: *//p' project.yml)}
BUILD_NUMBER=${BUILD_NUMBER:-$(date +%Y%m%d%H%M)}
KEY_PATH=${ASC_KEY_PATH:-$HOME/.appstoreconnect/private_keys/AuthKey_$ASC_KEY_ID.p8}
RCODESIGN=${RCODESIGN:-$(command -v rcodesign || true)}
[[ -x "$RCODESIGN" ]] || { echo "rcodesign missing: cargo install apple-codesign --bin rcodesign" >&2; exit 1; }
TEAM=$(openssl x509 -in "$DIST_CERT_DIR/dist.pem" -noout -subject | sed -nE 's/.*OU ?= ?([A-Z0-9]{10}).*/\1/p')
DATA=.build/AppStoreData
APP=$DATA/Build/Products/Release-iphoneos/Mailcover.app
OUT=.build/AppStore
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "App Store profiles for $BUNDLE_ID, its widgets and its notification extension (team $TEAM) …"
CAPABILITIES=PUSH_NOTIFICATIONS python3 Scripts/asc_profile.py "$ASC_KEY_ID" "$ASC_ISSUER_ID" "$KEY_PATH" "$BUNDLE_ID" "$DIST_CERT_DIR/dist.pem" - \
  "$WORK/app.mobileprovision" "mailcover iOS App Store" IOS_APP_STORE
python3 Scripts/asc_profile.py "$ASC_KEY_ID" "$ASC_ISSUER_ID" "$KEY_PATH" "$BUNDLE_ID.notifications" "$DIST_CERT_DIR/dist.pem" - \
  "$WORK/notifications.mobileprovision" "mailcover Notifications iOS App Store" IOS_APP_STORE
python3 Scripts/asc_profile.py "$ASC_KEY_ID" "$ASC_ISSUER_ID" "$KEY_PATH" "$BUNDLE_ID.widgets" "$DIST_CERT_DIR/dist.pem" - \
  "$WORK/widgets.mobileprovision" "mailcover Widgets iOS App Store" IOS_APP_STORE

echo "Build $BUILD_NUMBER …"
xcodegen generate >/dev/null
rm -rf "$APP"
xcodebuild -project Mailcover.xcodeproj -scheme Mailcover -configuration Release -destination "generic/platform=iOS" \
  -derivedDataPath $DATA CURRENT_PROJECT_VERSION="$BUILD_NUMBER" CODE_SIGNING_ALLOWED=NO build 2>&1 \
  | grep -E "error:|BUILD (SUCCEEDED|FAILED)" || true
[[ -d "$APP" ]] || { echo "Build failed." >&2; exit 1; }

echo "Signing …"
# App Store entitlements: no get-task-allow; beta-reports-active lets TestFlight take the build. The app group holds the
# account key and the list the widgets show, and keeps the key across an app transfer: it is signed in once the
# profile grants it (developer portal: App Groups, then assign it to both App IDs).
entitlements() { # bundle ID, profile, output
  openssl smime -inform der -verify -noverify -in "$2" -out "$WORK/profile.plist" 2>/dev/null
  /usr/libexec/PlistBuddy -c "Clear dict" \
    -c "Add :application-identifier string $TEAM.$1" \
    -c "Add :com.apple.developer.team-identifier string $TEAM" \
    -c "Add :beta-reports-active bool true" \
    -c "Add :keychain-access-groups array" -c "Add :keychain-access-groups:0 string $TEAM.$BUNDLE_ID" \
    "$3" >/dev/null
  if /usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.security.application-groups" "$WORK/profile.plist" 2>/dev/null | grep -q "group.$BUNDLE_ID"; then
    /usr/libexec/PlistBuddy -c "Add :com.apple.security.application-groups array" \
      -c "Add :com.apple.security.application-groups:0 string group.$BUNDLE_ID" "$3" >/dev/null
  else
    echo "The app group group.$BUNDLE_ID is not in the profile for $1. Create it in the developer portal and assign it" >&2
    echo "to the App ID: without it the widgets can't see the list, and the key would not survive an app transfer." >&2
    [[ "${ALLOW_NO_GROUP:-0}" == 1 ]] || exit 1
  fi
}
entitlements "$BUNDLE_ID" "$WORK/app.mobileprovision" "$WORK/app.plist"
entitlements "$BUNDLE_ID.widgets" "$WORK/widgets.mobileprovision" "$WORK/widgets.plist"
entitlements "$BUNDLE_ID.notifications" "$WORK/notifications.mobileprovision" "$WORK/notifications.plist"
# Pull notifications: the app's profile carries push once the capability is on (asc_profile.py turns it on)
openssl smime -inform der -verify -noverify -in "$WORK/app.mobileprovision" -out "$WORK/profile.plist" 2>/dev/null
if [[ "$(/usr/libexec/PlistBuddy -c "Print :Entitlements:aps-environment" "$WORK/profile.plist" 2>/dev/null)" == production ]]; then
  /usr/libexec/PlistBuddy -c "Add :aps-environment string production" "$WORK/app.plist" >/dev/null
else
  echo "The App Store profile for $BUNDLE_ID has no push entitlement: pull notifications would not work." >&2
  exit 1
fi
chmod -R u+w "$APP"
keys=(--pem-file "$DIST_CERT_DIR/dist.key" --pem-file "$DIST_CERT_DIR/dist.pem")
WIDGETS="$APP/PlugIns/MailcoverWidgets.appex"
cp "$WORK/widgets.mobileprovision" "$WIDGETS/embedded.mobileprovision"
"$RCODESIGN" sign "${keys[@]}" --entitlements-xml-file "$WORK/widgets.plist" "$WIDGETS" >/dev/null 2>&1
NOTIFICATIONS="$APP/PlugIns/MailcoverNotifications.appex"
cp "$WORK/notifications.mobileprovision" "$NOTIFICATIONS/embedded.mobileprovision"
"$RCODESIGN" sign "${keys[@]}" --entitlements-xml-file "$WORK/notifications.plist" "$NOTIFICATIONS" >/dev/null 2>&1
cp "$WORK/app.mobileprovision" "$APP/embedded.mobileprovision"
"$RCODESIGN" sign "${keys[@]}" --entitlements-xml-file "$WORK/app.plist" --exclude '**' "$APP" >/dev/null 2>&1
codesign --verify --strict --deep "$APP"

mkdir -p "$OUT" "$WORK/Payload"
cp -R "$APP" "$WORK/Payload/"
IPA="$PWD/$OUT/mailcover-$BUILD_NUMBER.ipa"
(cd "$WORK" && zip -qry "$IPA" Payload)
echo "Package: $IPA"

[[ "${UPLOAD:-1}" == 1 ]] || exit 0
# altool finds the key in ~/.appstoreconnect/private_keys by its ID.
echo "Validating and uploading …"
xcrun altool --validate-app -f "$IPA" -t ios --apiKey "$ASC_KEY_ID" --apiIssuer "$ASC_ISSUER_ID"
xcrun altool --upload-app -f "$IPA" -t ios --apiKey "$ASC_KEY_ID" --apiIssuer "$ASC_ISSUER_ID"
echo "Uploaded. After processing (about 15 min) build $BUILD_NUMBER shows up in App Store Connect › TestFlight."
