<div align="center">

# mailcover

**Email aliases we know nothing about.**

Your SSH key is your account. Pay with Monero. No email, no password, no logs.

[mailcover.de](https://mailcover.de) · [How it works](docs/design.md) · [Tor](https://mailcover.de/#tor) · [Security](SECURITY.md) · [Releases](https://github.com/DGTL-Solutions/mailcover/releases)

</div>

![How mailcover works](docs/img/how-it-works.svg)

## Get started

Make a key just for mailcover and use only that one here. Otherwise your SSH client logs in with your usual
key, and if that key is also on GitHub or your servers, it says who you are.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/mailcover
printf 'Host ssh.mailcover.de\n  IdentityFile ~/.ssh/mailcover\n  IdentitiesOnly yes\n' >> ~/.ssh/config
ssh ssh.mailcover.de
```

A wizard walks you through it: pick a package, pay with the QR code, confirm your address, get your first alias.
Prefer single commands?

```bash
ssh ssh.mailcover.de buy 100            # voucher and Monero address (100 aliases €6.49, 500 aliases €12.99)
ssh ssh.mailcover.de redeem <voucher>  # credits on your account
ssh ssh.mailcover.de verify            # confirm where your aliases forward to
ssh ssh.mailcover.de new you@x.com     # new alias
ssh ssh.mailcover.de off <alias>       # delete it
ssh ssh.mailcover.de help              # everything else
```

Every alias is shown once. **Save it**: we keep no list, so we cannot show it again.

On iPhone, the [app](https://apps.apple.com/app/id6849959336) does the same in a few taps, with a widget and a
Control Center button. In **Bitwarden** (extension, desktop and mobile apps), `ssh ssh.mailcover.de token you@x.com`
gives an API token: pick the service addy.io, email domain `mailcover.de`, server URL `https://api.mailcover.de`, and
the generator makes aliases ([how](https://mailcover.de/#password-managers),
[design](docs/design.md#18-api-for-password-managers)).

## Why you can trust it

- **Nothing to leak.** Aliases are stored nowhere. Each alias is the key to one encrypted slot; without it the
  file is noise. Mail passes through RAM only.
- **No identity.** No email address, no password, no browser. Your SSH key is the account, Monero pays.
- **Verifiable.** Open source, reproducible builds, releases signed by the owner and by Sigstore. The server
  only installs a release if its own build matches byte for byte.
- **Honest about limits.** What we can still see is written down in the [threat model](docs/design.md).

Want mail that never leaves us in plain text? **[Pull](docs/pull.md)** encrypts it to your key on arrival.

## Docs

| | |
|---|---|
| [docs/design.md](docs/design.md) | design, threat model, audit results |
| [docs/pull.md](docs/pull.md) | pull mode and verifying the `mailcover sync` binary |
| [docs/operations.md](docs/operations.md) | running the server: VM, admin, signed updates, how data is stored |
| [CONTRIBUTING.md](CONTRIBUTING.md) | development, `make check` |
| [SECURITY.md](SECURITY.md) | report a vulnerability privately |

## License

[AGPL-3.0](LICENSE)
