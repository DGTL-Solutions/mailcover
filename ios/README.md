# mailcover for iPhone and iPad

The same account as `ssh ssh.mailcover.de`, as an app. SwiftUI only, no third-party packages, iOS and iPadOS 26.1 and later. Black and white like mailcover.de, with the same opening animation.

- **Its own SSH client** ([`Core/SSH`](Mailcover/Core/SSH)), made of Network.framework and CryptoKit: post-quantum key exchange (`mlkem768x25519-sha256`, falling back to `curve25519-sha256`), `aes256-gcm@openssh.com`, and a pinned `ssh-ed25519` host key. A server with a different key never receives anything.
- **The key is the account.** It is generated on first launch and stored in this device's keychain only. It never goes to iCloud Keychain or a backup. A new phone joins with a link code.
- **The aliases list lives only on the phone.** The server has no list. The app writes down every alias it makes, every address it confirms and every voucher it buys, in one file that is kept out of backups. You can export it as text.
- **Optional purchase through Apple.** 100 or 500 aliases as consumable in-app purchases. The server gets the transaction as Apple signed it (`redeem-apple`) and checks the signature against Apple Root CA - G3 itself. No account token is sent, so Apple knows who paid and the server does not. A purchase is finished with Apple only after the server has counted it. Vouchers are redeemed over SSH only: App Review does not allow codes for things bought elsewhere (guideline 3.1.1).
- **Pull in its own tab.** A year of pull through Apple (`.pull1y`, a non-renewing subscription), pull aliases, and the mail itself: fetched over SSH, decrypted on the phone with its own age implementation, kept only here (not in iCloud or backups), then deleted on the server. HTML loads nothing from the internet. Optional notifications: the server sends Apple a push with no content, the notification extension (`MailcoverNotifications`) fetches and decrypts the mail and writes sender and subject itself, or only "New mail", as chosen in the app.
- **Free start and a way out.** Three aliases once per iPhone, if the server offers them. Settings › Delete all data removes the aliases, everything the server keeps under the key, and the key.
- **New Alias from anywhere:** a Control Center button (also for the Lock Screen and the Action button), Home Screen and Lock Screen widgets, and quick actions on the app icon (a new alias, or copy one of the newest three). For Siri, Spotlight and the Shortcuts app it is also an App Intent, which returns the alias.

`Shared/` is compiled into the app and into the widget extension. Both read the list and the key from the app group.

## Build

```sh
cd ios
xcodegen generate                     # after every change to project.yml
open Mailcover.xcodeproj              # scheme Mailcover
xcrun swift Scripts/GenerateIcon.swift  # redraws the app icon
```

Tests: `xcodebuild -project Mailcover.xcodeproj -scheme Mailcover -destination 'platform=iOS Simulator,name=iPhone 17' test`.

The bundle ID is set only in `project.yml` (`MAILCOVER_BUNDLE_ID`). The account key is kept in the app group `group.<bundle ID>`, so it survives a transfer of the app to another developer account.

## Release

`DIST_CERT_DIR=<folder with dist.key and dist.pem> Scripts/release-appstore.sh` builds, signs with rcodesign and uploads to TestFlight. It reads the App Store Connect API key from `~/.appstoreconnect/asc.env`. `UPLOAD=0` only builds the `.ipa`. The app has to exist in App Store Connect first, and the app group `group.<bundle ID>` has to be assigned to the App ID in the developer portal.

Purchases in the simulator: the scheme runs against `Mailcover.storekit`, without App Store Connect.

Screenshots and UI checks: launch with `-demo` (Debug builds only). This shows a made-up account and never contacts the server. Add `-pull` for a pull account with mail, `-tab pull` or `-tab account` to start in that tab.

The notification extension needs its own App ID `<bundle ID>.notifications` with the app group assigned, like the widgets. The release script turns on push for the app's App ID.

