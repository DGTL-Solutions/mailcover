# Pull: mail that never leaves us in plain text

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

## On the iPhone

The mailcover app has a Pull tab: buy a year through Apple (34.99 €) or redeem a `p-…` voucher, make pull aliases,
and read the mail there. The phone fetches, decrypts with its own key and deletes on the server, like
`mailcover sync`. Only one device holds the pull key: if it is your computer, the app offers to take it over
(`pullkey`), and the other way round.

Notifications are opt-in. Our server then sends Apple a push with nothing about the mail in it; the phone fetches and
decrypts the mail and writes sender and subject into the notification itself, or only "New mail" if you choose so.
Apple learns that and when your phone was woken. Details in [design.md](design.md), section 17.

## Install and verify `mailcover sync`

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
