# Contributing

Thanks for helping. mailcover is small on purpose, and a few rules keep it that way.

## Ground rules

- **Zero knowledge first.** A change must not store, log or send anything that could link an alias, an
  account, a destination address or a payment. If in doubt, open an issue first.
- **No new dependencies.** Only the Go standard library and `golang.org/x/crypto`.
- **Security issues** go through [SECURITY.md](SECURITY.md), never into a public issue or pull request.

## Development

Needs Go (the version is in `go.mod`). Everything runs locally, without a server or a wallet.

```bash
make build     # ./mailcover
make test      # unit and end-to-end tests
make check     # gofmt, vet, staticcheck, race tests, govulncheck, mc-update test (same as CI)
```

`TestAgeInterop` and `TestLiveWallet` are skipped unless their tools or wallets are available.

## Pull requests

- One topic per pull request, with tests for new behaviour.
- `make check` must pass.
- Write code comments, commit messages and docs in English.
- Releases are made only from tags signed by the maintainer, see [docs/operations.md](docs/operations.md#updates).

## Layout

| Path | What |
|---|---|
| `*.go` | the `mailcover` program: SMTP, SSH, storage, payments, pull |
| `deploy/fcos/` | the VM: Butane config, `mc-update`, containers (Unbound, Tor, Monero) |
| `deploy/release.sh` | reproducible release build, also used by the VM |
| `deploy/mc` | admin CLI |
| `docs/` | design and threat model |
| `site/` | the website at [mailcover.de](https://mailcover.de) |

`deploy/release.sh` and `deploy/fcos/containers/` must keep their paths: running VMs use them from every
signed release.
