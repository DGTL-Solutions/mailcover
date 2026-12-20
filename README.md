# mailcover

**[mailcover.de](https://mailcover.de)** · `ssh ssh.mailcover.de` · [Onion](https://mailcover.de/#tor)

Zero-knowledge email aliases over SSH. Your SSH key is your account: no email address, no password, no
browser login. You pay with Monero. One Go program, no database, no logs, no queue. All that is stored is
one encrypted file that reveals nothing without an alias or a key.

```
sender ──SMTP:25, TLS only──▶ [mailcover] ──SMTP, TLS only with a valid certificate──▶ your inbox
                              RAM only, no queue
                                    │
                                    └─ pull: encrypted to your key on arrival ──▶ mailcover sync
```

The full design with threat model and audit results: [docs/design.md](docs/design.md).

## Usage

Run `ssh ssh.mailcover.de` in a terminal without a command and a wizard walks you through everything:
pick a package, pay with a QR code, wait for the confirmations, confirm your address, create your first
alias. The single commands:

```
ssh ssh.mailcover.de buy 20          voucher and Monero address (20 aliases €5, 100 aliases €15)
ssh ssh.mailcover.de redeem <code>   add the credits to your account, creates it on first use
ssh ssh.mailcover.de verify          confirm a destination address (up to 3)
ssh ssh.mailcover.de new you@x.com   new alias that forwards to a confirmed address
ssh ssh.mailcover.de off <alias>     delete an alias
ssh ssh.mailcover.de status          credits, addresses, devices
ssh ssh.mailcover.de link            add another device
ssh ssh.mailcover.de help            all commands
```

**Every alias and every voucher is shown exactly once. Save it.** We keep no list of your aliases and
cannot link them to an account, so we cannot show them again. Before you redeem it, a voucher is the only
proof of your payment.

Every forwarded mail carries `X-Mailcover-Alias` and `X-Mailcover-Stop` at the top. Sending a mail from the
destination to `stop-<alias>@mailcover.de` with the subject `mailcover stop <alias>` deletes the alias.

### Pull: mail that never leaves us in plain text

€30 a year, 20 aliases included, needs an Ed25519 key. Mail to a pull alias is encrypted on arrival with
[age](https://age-encryption.org) to your public SSH key and stays with us for 72 hours at most.

```
ssh-keygen -t ed25519 -f ~/.ssh/mailcover
ssh -i ~/.ssh/mailcover ssh.mailcover.de buy pull
ssh -i ~/.ssh/mailcover ssh.mailcover.de redeem p-…
ssh -i ~/.ssh/mailcover ssh.mailcover.de new --pull
mailcover sync ~/Mail                 fetch, decrypt here, write to the Maildir, then delete on the server
```

Without our program: `ssh … pull > m.tar`, unpack, `age -d -i ~/.ssh/mailcover <id>.age`, then
`ssh … ack <id> …`. Read the Maildir with mutt, aerc, neomutt or a local Dovecot.

### Install and verify `mailcover sync`

Ready-made binaries for Linux and macOS (amd64, arm64) come with every
[release](https://github.com/DGTL-Solutions/mailcover/releases). Before running one, check that the
checksums were signed by the release workflow of exactly this tag and commit
([cosign](https://docs.sigstore.dev/cosign/system_config/installation/)). If any step fails, the block
stops and installs nothing:

```bash
v=v2.0.5; f=mailcover-darwin-arm64
(set -eu
c=$(git ls-remote https://github.com/DGTL-Solutions/mailcover "refs/tags/$v^{}" | cut -f1)
for x in $f SHA256SUMS SHA256SUMS.sigstore.json; do
  curl -fsSLO https://github.com/DGTL-Solutions/mailcover/releases/download/$v/$x
done
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/DGTL-Solutions/mailcover/.github/workflows/release.yml@refs/tags/$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-sha "$c" SHA256SUMS
shasum -a 256 -c --ignore-missing SHA256SUMS
install -m 0755 $f ~/.local/bin/mailcover && echo "$v verified and installed")
```

The Sigstore signature shows that this repository's workflow built the tag. Anyone who can push a tag gets
one too. That is why the VM also requires the owner's GPG signature on the tag, and only the owner may
create `v*` tags. The safest option is to build it yourself and compare.

Or build it yourself, byte for byte the same result: `TARGETS=darwin/arm64 ./deploy/release.sh`
(needs Go, the version is in `go.mod`).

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
([docs/design.md](docs/design.md), sections 3 and 17).

## Security and contributing

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md). For everything else, see
[CONTRIBUTING.md](CONTRIBUTING.md): `make check` runs what CI runs.

## Operations

### New VM (Fedora CoreOS on Proxmox)

The whole VM is defined in one Butane file: [deploy/fcos/mailcover.bu.in](deploy/fcos/mailcover.bu.in).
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

### Admin

Copy [deploy/mc](deploy/mc) to `~/.local/bin/mc` and add a host `mailcover` to `~/.ssh/config` (port 2222,
user `mailcoveradmin`, via the Proxmox host). The owner key is derived from your SSH key on every call and
stored nowhere.

```bash
mc new --to you@x.com        # alias without an account
mc off <alias> | mc to <alias> --to new@x.com | mc check <alias>
mc account "<ssh-key>" <address> <n>   # account with a confirmed address and n credits (e.g. for an iPhone)
mc voucher <n> <days>        # admin voucher, signed locally, 90 days at most
mc stats | mc version
mc update --status | mc update --rollback
```

### Updates

A release is only made from a tag signed by the owner:

```bash
git tag -s v2.0.5 -m v2.0.5 && git push origin v2.0.5
```

The workflow [release.yml](.github/workflows/release.yml) tests, builds reproducibly and signs the
checksums via Sigstore. The VM checks every 15 minutes (`mc-update`) and installs a release only if

1. the tag is signed with the GPG key from `RELEASE_FPR`,
2. the checksums were signed by the release workflow of exactly this tag (public in the Rekor log),
3. its own build from the tag (fixed Go version, fixed container) gives the same SHA-256.

Then it restarts and checks ports 25 and 22. If the service does not come up, it automatically goes back
to the previous binary, and the tag is never tried again. The data file is kept across every update.
A compromised CI or a stolen GitHub login alone therefore gets nothing onto the server. If the newest tag
fails, the VM takes the next older valid one, so an unsigned tag (such as `v999.0.0`) cannot hold up
updates. Once its signature check has failed, it is not fetched again (`mc-update --status` lists it under
"unsigniert", unsigned).

To check that a release matches the source code: `./deploy/release.sh --check v2.0.5`.

The website in `site/` goes live automatically on every push to `main` ([site.yml](.github/workflows/site.yml)).

## License

AGPL-3.0, see [LICENSE](LICENSE).
