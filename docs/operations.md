# Operations

How the hosted service at [mailcover.de](https://mailcover.de) is run. Everything here also works for your own instance.

## New VM (Fedora CoreOS on Proxmox)

The whole VM is defined in one Butane file: [deploy/fcos/mailcover.bu.in](../deploy/fcos/mailcover.bu.in).
mailcover runs as a static binary under systemd, the two Monero wallets (view only) in containers.
Firewall inside the VM (nftables), journal in RAM only, no core dumps, system updates via Zincati.
The VM rebuilds the Unbound and Tor containers every week with fresh Fedora packages.

```bash
# Build the Ignition file (needs gpg and butane). RELEASE_FPR: GPG key that signs release tags.
DOMAIN=mailcover.de IP=203.0.113.10/26 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
SSH_KEY=~/.ssh/id_ed25519.pub SSH_FROM=198.51.100.7 ADMIN=admin@example.org \
NODE1=node1.example:18089:<ip> NODE2=node2.example:18089:<ip> \
RELEASE_FPR=<40 hex> ./deploy/fcos/build.sh

# Create the VM (second disk for pull, without backup)
scp deploy/fcos/out/mailcover.ign deploy/fcos/provision-vm.sh root@proxmox:/root/
ssh root@proxmox ./provision-vm.sh <vmid> <mac> /root/mailcover.ign <fcos-proxmoxve.qcow2>
```

On first boot the VM fetches the newest signed release itself (see Updates). Then, once:

```bash
mc init                                              # create the file, owner key from your SSH key
printf '%s\n%s\n%s\n' <address> <viewkey> <height> | ssh mailcover sudo mc-wallet-setup
# fill in /etc/mailcover-pay.env (template in the file), then: sudo systemctl restart mailcover
```

Requirements: a public IPv4 address with port 25 open in both directions (Hetzner: unlocked via support),
PTR record pointing to the MX name, DNSSEC for the domain.

API for password managers (optional, `MAILCOVER_API_LISTEN=:443` in `/etc/mailcover.env`): an A record for
`api.<domain>` (not proxied, `mc dns` prints it) and port 443 open. The certificate comes from Let's Encrypt over
TLS-ALPN-01 on that port and is renewed by mailcover itself; nothing else listens on 80 or 443.
For a staging run set `MAILCOVER_ACME_DIRECTORY` to the staging directory URL and restart the service.
Remove the setting and restart to switch to production. Each directory URL has its own account key and
certificate cache. Unscoped files in the root of `acme/` are ignored. Check the trusted HTTPS response
before distributing tokens.

## Monero pricing

With Monero enabled, the server needs HTTPS access to `api.kraken.com`. It reads the public XMR/EUR
ask at startup and every five minutes. New quotes pause if no valid rate has arrived for 15 minutes.
Check both wallet heights and Kraken connectivity if quoting fails. A spread above 5% or an ask outside
€10 to €10,000 is rejected. No customer data is sent to Kraken.

Keep the existing `20:` and `100:` entries in `MAILCOVER_PRICE` for pre-existing vouchers.
The `pull:` price still applies. New `buy 100` and `buy 500` vouchers use euro prices and require
the same database key for redemption. A rollback to a version before euro pricing cannot process
these vouchers. Retain the key and restore a compatible build before accepting redemptions.

## Pull notifications (APNs)

The iOS app can be woken when pull mail arrives (docs/design.md, section 17). It needs an APNs key from the Apple
developer account (Certificates, Identifiers & Profiles › Keys, with "Apple Push Notifications service"), stored as
`apns.p8` in the data directory (mode 0600, owner of the service), and in `/etc/mailcover-pay.env`:

```
MAILCOVER_APNS=<key ID>:<team ID>     # with MAILCOVER_APPLE_BUNDLE as the topic
```

Without it, or with a broken key, the server logs `push off:` once and runs without push: mail is unaffected and the
app gets "push notifications are not available". Push needs outbound HTTPS to `api.push.apple.com` (and
`api.sandbox.push.apple.com` for builds from Xcode). Failed pushes are logged without token or mailbox.

The notification extension `<bundle ID>.notifications` needs the app group `group.<bundle ID>` assigned in the
developer portal, like the widgets; `release-appstore.sh` turns on the push capability of the app's App ID itself.

## Admin

Copy [deploy/mc](../deploy/mc) to `~/.local/bin/mc` and add a host `mailcover` to `~/.ssh/config` (port 2222,
user `mailcoveradmin`, via the Proxmox host). The owner key is derived from your SSH key on every call and
stored nowhere.

```bash
mc new --to you@x.com        # alias without an account
mc off <alias> | mc to <alias> --to new@x.com | mc check <alias>
mc account "<ssh-key>" <address> <n>   # account with a confirmed address and n credits (e.g. for an iPhone)
mc voucher <n> <days>        # admin voucher, signed locally, 90 days at most
mc stats | mc version
mc grow 262144                # more alias slots, without a restart
mc update --status | mc update --rollback
```

## Free aliases (DeviceCheck)

The iOS app offers 3 aliases once per iPhone, only for a key without an account. Create a key with
"DeviceCheck" enabled in the developer account, put it into the data directory as `devicecheck.p8`
(owner `mailcover`, mode 600) and set `MAILCOVER_DEVICECHECK=<key ID>:<team ID>`. A broken setting logs
`free aliases off:` once. Apple keeps the "had them" bit per device and developer team, so it survives
reinstalling the app. Pull is never free.

## Updates

A release is only made from a tag signed by the owner:

```bash
git tag -s v2.0.5 -m v2.0.5 && git push origin v2.0.5
```

The workflow [release.yml](../.github/workflows/release.yml) tests, builds reproducibly and signs the
checksums via Sigstore. The VM checks every 15 minutes (`mc-update`) and installs a release only if

1. the tag is signed with the GPG key from `RELEASE_FPR`,
2. the checksums were signed by the release workflow of exactly this tag (public in the Rekor log),
3. its own build from the tag (fixed Go version, fixed container) gives the same SHA-256.

Then it restarts and checks ports 25 and 22. If the service does not come up, it automatically goes back
to the previous binary, and the tag is never tried again. The data file is kept across every update.
A compromised CI or a stolen GitHub login alone therefore gets nothing onto the server. If the newest tag
fails, the VM takes the next older valid one, so an unsigned tag (such as `v999.0.0`) cannot hold up
updates. Once its signature check has failed, it is not fetched again (`mc-update --status` lists it under
"unsigned").

To check that a release matches the source code: `./deploy/release.sh --check v2.0.5`.

The website in `site/` goes live automatically on every push to `main` ([site.yml](../.github/workflows/site.yml)).

## How the data is stored

- **Aliases:** 130 random bits. The alias determines a slot number and a key; the slot holds the
  destination, encrypted. The alias itself is stored nowhere: without it, the destination cannot be found.
- **Accounts:** found via a hash of the public SSH key and encrypted with it. They hold credits, hashes of
  the confirmed addresses (Argon2id) and random device labels. No reference to aliases.
- **Vouchers:** recorded only when redeemed, as a hash. Who paid which voucher is stored nowhere; the
  wallet only sees payments with a payment ID.
- **One file**, slots are overwritten in place, changes go through a journal.
- **Pull:** one `.age` file per mail, on a separate disk without backup.

What can still be seen, and by whom, is stated plainly in the threat model
([docs/design.md](design.md), sections 3 and 17).
