# mailcover

Zero-Knowledge-Mailaliasse über SSH. Dein SSH-Schlüssel ist dein Konto: keine E-Mail-Adresse, kein
Passwort, keine Anmeldung im Browser. Bezahlt wird mit Monero. Ein Go-Programm, keine Datenbank, keine Logs,
keine Queue. Gespeichert wird eine verschlüsselte Datei, die ohne Alias oder Schlüssel nichts verrät.

```
Absender ──SMTP:25, nur TLS──▶ [mailcover] ──SMTP, nur TLS mit gültigem Zertifikat──▶ dein Postfach
                               nur RAM, keine Queue
                                     │
                                     └─ Pull: sofort an deinen Schlüssel verschlüsselt ──▶ mailcover sync
```

Die ganze Planung mit Bedrohungsmodell und den Ergebnissen der Prüfungen: [docs/v2-plan.md](docs/v2-plan.md).

## Benutzen

Ohne Befehl, also nur `ssh ssh.mailcover.de` im Terminal, führt ein Assistent durch alles: Paket wählen, mit QR-Code bezahlen, auf die Bestätigungen warten, Adresse bestätigen, ersten Alias anlegen. Die einzelnen Befehle:

```
ssh ssh.mailcover.de buy 20          Gutschein und Monero-Adresse (20 Aliasse 5 €, 100 Aliasse 15 €)
ssh ssh.mailcover.de redeem <code>   Guthaben aufs Konto, legt es beim ersten Mal an
ssh ssh.mailcover.de verify          eine Zieladresse bestätigen (bis zu 3)
ssh ssh.mailcover.de new du@x.de     neuer Alias, leitet an die bestätigte Adresse weiter
ssh ssh.mailcover.de off <alias>     Alias löschen
ssh ssh.mailcover.de status          Guthaben, Adressen, Geräte
ssh ssh.mailcover.de link            weiteres Gerät hinzufügen
ssh ssh.mailcover.de                 alle Befehle
```

**Jeder Alias und jeder Gutschein wird genau einmal angezeigt. Leg ihn sicher ab.** Wir führen keine Liste
deiner Aliasse und können sie keinem Konto zuordnen, also auch nicht wieder anzeigen. Ein Gutschein ist vor
dem Einlösen der einzige Beleg deiner Zahlung.

Jede weitergeleitete Mail trägt oben `X-Mailcover-Alias` und `X-Mailcover-Stop`. Wer eine Mail vom Ziel
an `stop-<alias>@mailcover.de` mit dem Betreff `mailcover stop <alias>` schickt, löscht den Alias.

### Pull: Mail, die uns nie im Klartext verlässt

30 € im Jahr, 20 Aliasse inklusive, braucht einen Ed25519-Schlüssel. Mail an einen Pull-Alias wird beim
Eintreffen mit [age](https://age-encryption.org) an deinen öffentlichen SSH-Schlüssel verschlüsselt und
liegt höchstens 72 Stunden bei uns.

```
ssh-keygen -t ed25519 -f ~/.ssh/mailcover
ssh -i ~/.ssh/mailcover ssh.mailcover.de buy pull
ssh -i ~/.ssh/mailcover ssh.mailcover.de redeem p-…
ssh -i ~/.ssh/mailcover ssh.mailcover.de new --pull
mailcover sync ~/Mail                 holen, hier entschlüsseln, in den Maildir, dann auf dem Server löschen
```

Ohne unser Programm: `ssh … pull > m.tar`, entpacken, `age -d -i ~/.ssh/mailcover <id>.age`, danach
`ssh … ack <id> …`. Den Maildir lesen mutt, aerc, neomutt oder ein lokaler Dovecot.

### `mailcover sync` installieren und prüfen

Fertige Programme für Linux und macOS (amd64, arm64) liegen bei jedem
[Release](https://github.com/DGTL-Solutions/mailcover/releases). Vor dem Ausführen prüfen, wie es die VM
auch tut: Der Tag ist vom Owner signiert, und die Prüfsummen hat der Release-Workflow aus genau diesem Tag
und Commit signiert. Die Sigstore-Signatur allein reicht nicht, die bekommt jeder, der einen Tag pushen kann.

Release-Schlüssel des Owners: [deploy/release-key.asc](deploy/release-key.asc), Fingerprint
`9E2E C738 C419 8196 2EF0  ED29 EDCA D95D 4091 9E27`.

Braucht git, gpg und [cosign](https://docs.sigstore.dev/cosign/system_config/installation/). Schlägt ein
Schritt fehl, bricht der Block ab und installiert nichts:

```bash
v=v2.0.1; f=mailcover-darwin-arm64
fpr=9E2EC738C41981962EF0ED29EDCAD95D40919E27
(set -eu; d=$(mktemp -d); export GNUPGHOME=$d
curl -fsSL https://raw.githubusercontent.com/DGTL-Solutions/mailcover/main/deploy/release-key.asc | gpg -q --import
# 1. Tag vom Owner signiert, der Name steht im signierten Tag selbst
git -c advice.detachedHead=false clone -q --depth 1 --branch $v https://github.com/DGTL-Solutions/mailcover $d/src
git -C $d/src verify-tag --raw $v 2>&1 | grep -q "^\[GNUPG:\] VALIDSIG .* $fpr\$"
git -C $d/src cat-file tag $v | grep -qx "tag $v"
c=$(git -C $d/src rev-parse "$v^{commit}")
# 2. Prüfsummen vom Release-Workflow genau dieses Tags und Commits signiert
for x in $f SHA256SUMS SHA256SUMS.sigstore.json; do
  curl -fsSLO https://github.com/DGTL-Solutions/mailcover/releases/download/$v/$x
done
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/DGTL-Solutions/mailcover/.github/workflows/release.yml@refs/tags/$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-sha $c SHA256SUMS
# 3. Programm passt zur Prüfsumme
shasum -a 256 -c --ignore-missing SHA256SUMS
install -m 0755 $f ~/.local/bin/mailcover && echo "$v geprüft und installiert")
```

Oder selbst bauen, gleiches Ergebnis Byte für Byte: `TARGETS=darwin/arm64 ./deploy/release.sh`
(braucht Go, die Version steht in `go.mod`).

## Wie die Daten liegen

- **Aliasse:** 130 Bit Zufall. Aus dem Alias leiten sich Fachnummer und Schlüssel ab, im Fach steht das Ziel
  verschlüsselt. Gespeichert wird der Alias nirgends: Ohne ihn ist das Ziel nicht zu finden.
- **Konten:** gefunden über einen Hash des öffentlichen SSH-Schlüssels, verschlüsselt damit. Darin
  Guthaben, Hashes der bestätigten Adressen (Argon2id), zufällige Geräte-Etiketten. Kein Verweis auf Aliasse.
- **Gutscheine:** werden erst beim Einlösen vermerkt, als Hash. Wer welchen Gutschein bezahlt hat, steht
  nirgends; die Wallet sieht nur Zahlungen mit Zahl-ID.
- **Eine Datei**, Plätze werden an Ort und Stelle überschrieben, Änderungen laufen über ein Journal.
- **Pull:** je Mail eine `.age`-Datei auf einer eigenen Platte ohne Backup.

Was wer trotzdem sieht, steht ehrlich im Bedrohungsmodell ([docs/v2-plan.md](docs/v2-plan.md), Abschnitt 3
und 17).

## Betrieb

### Neue VM (Fedora CoreOS auf Proxmox)

Die ganze VM steht in einer Butane-Datei: [deploy/fcos/mailcover.bu.in](deploy/fcos/mailcover.bu.in).
mailcover läuft als statisches Programm unter systemd, die zwei Monero-Wallets (nur zum Ansehen) in Containern.
Firewall in der VM (nftables), Journal nur im RAM, keine Core Dumps, Updates des Systems über Zincati.

```bash
# Ignition bauen (braucht gpg und butane). RELEASE_FPR: GPG-Schlüssel, der Release-Tags signiert.
DOMAIN=mailcover.de IP=203.0.113.10/26 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
SSH_KEY=~/.ssh/id_ed25519.pub SSH_FROM=198.51.100.7 ADMIN=admin@example.org \
NODE1=node1.example:18089:<ip> NODE2=node2.example:18089:<ip> \
RELEASE_FPR=<40 hex> ./deploy/fcos/build.sh

# VM anlegen (zweite Platte für Pull, ohne Backup)
scp deploy/fcos/out/mailcover.ign deploy/fcos/provision-vm.sh root@proxmox:/root/
ssh root@proxmox ./provision-vm.sh <vmid> <mac> /root/mailcover.ign <fcos-proxmoxve.qcow2>
```

Beim ersten Start holt sich die VM das neueste signierte Release selbst (siehe Updates). Danach einmalig:

```bash
mc init                                              # Datei anlegen, Owner-Key aus deinem SSH-Schlüssel
printf '%s\n%s\n%s\n' <adresse> <viewkey> <höhe> | ssh mailcover sudo mc-wallet-setup
# /etc/mailcover-pay.env füllen (Vorlage in der Datei), dann: sudo systemctl restart mailcover
```

Voraussetzungen: öffentliche IPv4 mit Port 25 rein und raus (Hetzner: Freischaltung über den Support),
PTR auf den MX-Namen, DNSSEC für die Domain.

### Admin

[deploy/mc](deploy/mc) nach `~/.local/bin/mc` kopieren, Host `mailcover` in `~/.ssh/config` (Port 2222,
Benutzer `mailcoveradmin`, über den Proxmox-Host). Der Owner-Key wird bei jedem Aufruf aus deinem
SSH-Schlüssel abgeleitet und nirgends gespeichert.

```bash
mc new --to du@x.de          # Alias ohne Konto
mc off <alias> | mc to <alias> --to neu@x.de | mc check <alias>
mc account "<ssh-key>" <adresse> <n>   # Konto mit bestätigter Adresse und n Guthaben (z. B. fürs iPhone)
mc voucher <n> <tage>        # Admin-Gutschein, lokal signiert, höchstens 90 Tage
mc stats | mc version
mc update --status | mc update --rollback
```

### Updates

Ein Release entsteht nur aus einem vom Owner signierten Tag:

```bash
git tag -s v2.0.1 -m v2.0.1 && git push origin v2.0.1
```

Der Workflow [release.yml](.github/workflows/release.yml) testet, baut reproduzierbar und signiert die
Prüfsummen über Sigstore. Die VM prüft alle 15 Minuten (`mc-update`) und spielt ein Release nur ein, wenn

1. der Tag mit dem GPG-Schlüssel aus `RELEASE_FPR` signiert ist,
2. die Prüfsummen vom Release-Workflow genau dieses Tags signiert sind (öffentlich im Log Rekor),
3. ihr eigener Build aus dem Tag (feste Go-Version, fester Container) denselben SHA-256 ergibt.

Danach Neustart und Prüfung von Port 25 und 22. Kommt der Dienst nicht hoch, geht es automatisch zurück
auf das vorige Programm, und der Tag wird nicht wieder versucht. Die Datei bleibt bei jedem Update erhalten.
Ein kompromittiertes CI oder ein gestohlener GitHub-Zugang allein bringt so nichts auf den Server.

Vergleichen, ob ein Release zum Quellcode passt: `./deploy/release.sh --check v2.0.1`.

Die Website unter `site/` geht bei jedem Push auf `main` automatisch live ([site.yml](.github/workflows/site.yml)).

## Lizenz

AGPL-3.0, siehe [LICENSE](LICENSE).
