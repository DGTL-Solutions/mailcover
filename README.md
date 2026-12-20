# mailcover

Zero-Knowledge-Mailaliasse zum Selberhosten. Ein Go-Programm. Keine Datenbank, keine Logs, keine Queue.
Gespeichert wird eine Datei von 1,3 MB, die ohne den Alias wie Zufall aussieht.

```
Absender ──SMTP:25, nur TLS──▶ [mailcover] ──SMTP, nur TLS mit gültigem Zertifikat──▶ Ziel-MX
                               nur RAM, keine Queue
```

## Wie die Datei funktioniert

Die Datei ist eine Wand aus **4.096 Fächern** zu je 328 Byte. Leere Fächer sind Zufall, belegte sind
verschlüsselt und sehen genauso aus. Die Größe ist immer gleich, egal wie viele Aliasse es gibt.

```
a    = Alias (Local-Part), 26 Zeichen Base32 = 130 Bit Zufall
id   = HKDF-SHA256(a, "id")    Fachnummer
k    = HKDF-SHA256(a, "key")   Schlüssel
Fach = id ‖ Nonce ‖ XChaCha20-Poly1305(k, Ziel auf 256 Byte aufgefüllt, AD = id)
```

* **Der Alias ist der Schlüssel.** Gespeichert wird er nirgends. Kommt eine Mail, steht er im `RCPT TO`.
  Daraus berechnet der Server Fachnummer und Schlüssel, öffnet das Fach, leitet weiter und vergisst alles.
* **Löschen** überschreibt das Fach mit Zufall. Danach ist das Ziel auch mit dem Alias nicht mehr zu finden.
  Grenze: Auf SSDs und Copy-on-Write-Dateisystemen (ZFS, Btrfs) können alte Blöcke physisch liegen bleiben.
  Wer sie wiederherstellt und den alten Alias kennt, liest das alte Ziel. Dagegen hilft nur Vollverschlüsselung.
* **Owner-Key:** Welche Fächer frei sind, steht verschlüsselt im Dateikopf. Öffnen kann ihn nur der
  Owner-Key. Er liegt nicht auf dem Server, sondern wird aus deinem SSH-Schlüssel abgeleitet (siehe Bedienung).
  Gebraucht für `new` und `off`, nie zum Weiterleiten.

| Wer | sieht |
|---|---|
| Dieb mit der Datei | nichts. Kein Ziel, kein Alias, nicht einmal die Anzahl |
| Dieb mit Datei und einem Alias | das Ziel dieses einen Alias |
| Wer Aliasse rät | 2¹³⁰ Möglichkeiten, mit Quantenrechner 2⁶⁵ |
| Absender | nur `@mailcover.de`, auch Fehlermeldungen verraten das Ziel nicht |
| Wer den laufenden Server übernimmt | Mails, die gerade durchlaufen. Das geht technisch nicht anders |

**Warum nicht ganz ohne Datei?** Der Code ist öffentlich. Ohne gespeichertes Geheimnis könnte jeder, der den
Alias kennt, das Ziel genauso ausrechnen wie der Server. Die einzige Alternative wäre ein Hauptschlüssel
auf dem Server. Der schützt nicht besser, macht Aliasse über 60 Zeichen lang, und Löschen oder Ziel ändern
ginge nicht mehr.

## Was mit einer Mail passiert

1. Annahme nur nach `STARTTLS`, sonst `530`.
2. `RCPT TO` wird sofort geprüft. Unbekannt oder gelöscht ergibt immer `550`. Ein Empfänger pro Zustellung.
   Höchstens 50 zugestellte Mails pro Alias und Stunde, darüber `451`. Der Zähler steht nur im RAM und
   verfällt stündlich.
3. Die Mail liegt nur im RAM, höchstens 25 MB, höchstens 2 gleichzeitig. Zeilenenden nur CRLF: nackte CR
   oder LF werden abgelehnt (`550`), damit kein SMTP-Smuggling durchgeht.
4. Noch während der Verbindung geht sie an den MX des Ziels, nur mit TLS und gültigem Zertifikat, bei
   MTA-STS nur an erlaubte MX. Der Absender bekommt `250` erst, wenn das Ziel `250` sagt. Sonst `550` oder
   `451`, dann versucht er es selbst erneut.
5. Die Mail wird nicht verändert, bis auf eine Kopfzeile ganz oben: `X-Mailcover-Alias: <alias>@domain`.
   So sieht man immer, über welchen Alias sie kam, auch bei BCC und Mailinglisten, und kann danach filtern.
   Die DKIM-Signatur des Absenders bleibt gültig, weil neue Kopfzeilen nicht signiert sind. Bounces an den
   Envelope-Absender `b-…@domain`, an `postmaster@` und `abuse@` werden angenommen und verworfen.

## Installation (Fedora CoreOS auf Proxmox)

Die ganze VM steht in einer Butane-Datei: [deploy/fcos/mailcover.bu.in](deploy/fcos/mailcover.bu.in).
Kein Container, kein Paketmanager: mailcover ist eine statische Datei, systemd sperrt sie ein
(eigener Benutzer, System nur lesbar, nur das Recht auf Port 25). Firewall in der VM (nftables): rein 25 und
22 (nur von `SSH_FROM`), raus 25, 53, 80/443, 123. Journal nur im RAM, keine Core Dumps, keine Snapshots der VM,
Updates automatisch über Zincati.

```bash
# auf dem Mac: Programm und Ignition bauen (braucht go und butane)
DOMAIN=mailcover.de IP=203.0.113.10/26 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
SSH_KEY=~/.ssh/id_ed25519.pub SSH_FROM=198.51.100.7 ./deploy/fcos/build.sh

# auf den Proxmox-Host kopieren und VM anlegen (FCOS-Abbild "Proxmox VE", stable)
scp deploy/fcos/out/mailcover.ign deploy/fcos/provision-vm.sh root@proxmox:/root/
ssh root@proxmox ./provision-vm.sh 256 00:50:56:xx:xx:xx /root/mailcover.ign /pfad/fedora-coreos-…-proxmoxve.x86_64.qcow2

# Programm in die VM (auch für Updates), dann einmalig init
scp deploy/fcos/out/mailcover mailcoveradmin@vm:/tmp/
ssh mailcoveradmin@vm 'sudo install -m 0755 /tmp/mailcover /usr/local/bin/ && sudo restorecon /usr/local/bin/mailcover'
mc init                                               # Owner-Key aus deinem SSH-Schlüssel (deploy/mc)
ssh mailcoveradmin@vm sudo mc dns 203.0.113.10        # Einträge setzen, DNSSEC an
```

Bei einem Update danach `sudo systemctl restart mailcover`.

Voraussetzungen: eigene öffentliche IPv4 mit Port 25 rein und raus (Hetzner: Robot-Firewall und Freischaltung
über den Support) und PTR auf den MX-Namen. Ohne Proxmox geht es auch mit `docker compose`:
`docker compose run --rm mailcover init`, dann `docker compose up -d`.

## Bedienung

Vom eigenen Rechner mit [deploy/mc](deploy/mc) (nach `~/.local/bin/mc` kopieren, Host `mailcover` in `~/.ssh/config`):

```bash
mc new --to du@gmail.com          # neuer Alias
mc off <alias>                    # löschen
mc to <alias> --to neu@x.de       # Ziel ändern
mc check <alias>                  # Ziel anzeigen
```

**Owner-Key aus dem SSH-Schlüssel:** `mc` lässt deinen SSH-Schlüssel einen festen Text unterschreiben, der
SHA-256 der Unterschrift ist der Owner-Key. RSA- und Ed25519-Unterschriften sind deterministisch, es kommt
immer derselbe Key heraus. Er wird nirgends gespeichert und geht nur per stdin an die VM. Wer den SSH-Schlüssel
hat, kann Aliasse anlegen und löschen; der Server allein kann es nicht. Bei einer neuen VM: `mc init`.

**Weitere Personen, nur mit SSH (z. B. iPhone-Kurzbefehl):** Der Benutzer `mcuser` darf per SSH genau zwei
Befehle: `new <adresse>` und `off <alias>`. Er hat einen eigenen Owner-Platz; dessen Key liegt auf dem Server
in `/etc/mailcover/owner-mcuser` (nur root), weil ein iPhone keinen Key ableiten kann.

```bash
mc owner add    # zeigt Platz und neuen Key einmal an; Key in /etc/mailcover/owner-mcuser in der VM legen
# öffentlichen SSH-Schlüssel der Person mit "restrict " davor in /var/home/mcuser/.ssh/authorized_keys eintragen
ssh mcuser@mx.mailcover.de "new sie@example.org"     # → neuer Alias
ssh mcuser@mx.mailcover.de "off <alias>"
```

Preis dafür: Wer die Platte stiehlt, kann mit diesem Key ablesen, wie viele Aliasse belegt sind. Jeder
Schlüssel von `mcuser` kann jeden Alias löschen, den er kennt; Aliasse gehören keinem bestimmten Owner. Ziele und
Aliasse bleiben geheim. Einer Person den Zugang entziehen: ihre Zeile aus `authorized_keys` löschen.
Den ganzen SSH-Zugang abschalten: zusätzlich `mc owner off <platz>`. Bestehende Aliasse leiten weiter.
Der Datenschlüssel der Belegungsliste bleibt dabei derselbe: Mit einer alten Kopie der Datei und dem
entfernten Key ließe sich weiter die Anzahl ablesen, Ziele und Aliasse nicht. Bis zu 8 Owner-Plätze, leere sehen aus wie Zufall.

Fertiger iPhone-Kurzbefehl: `deploy/ios/neue-tarn-adresse.shortcut.plist`. Am Mac mit iCloud signieren und per
AirDrop schicken; beim Import fragt er nach der echten Adresse.
Danach im Schritt „Skript über SSH ausführen“ den öffentlichen Schlüssel teilen und wie oben eintragen.

```sh
cp deploy/ios/neue-tarn-adresse.shortcut.plist k.shortcut   # sign liest nur Dateien mit Endung .shortcut
shortcuts sign --mode anyone --input k.shortcut --output "Neue Tarn-Adresse.shortcut"
```

**Backup:** [deploy/backup](deploy/backup) holt die Datei einmal am Tag auf den Mac, verschlüsselt sie mit
[age](https://age-encryption.org) und behält 7 Tage. Ohne Aliasse und Owner-Keys ist sie ohnehin unlesbar; age
verbirgt zusätzlich Kopf und Belegung, falls eine Kopie woanders landet. Einrichtung auf dem Mac:

```sh
age-keygen -o ~/.config/mailcover/backup-age.key        # Kopie in den Passwortmanager
tmutil addexclusion ~/.config/mailcover/backup-age.key  # nicht in Time Machine
age-keygen -y ~/.config/mailcover/backup-age.key > ~/Backups/mailcover/recipient.txt
cp deploy/backup ~/.local/bin/mailcover-backup          # launchd: täglich, eigene ssh_config ohne Includes
```

Ein gelöschter Alias steht danach noch bis zu 7 Tage in alten Backups.

**Neue VM, alte weg:** Neue VM aufsetzen, kein `init`. Das letzte Backup entschlüsseln
(`age -d -i ~/.config/mailcover/backup-age.key aliases-<datum>.bin.age > aliases.bin`), als
`/var/lib/mailcover/aliases.bin` ablegen (Besitzer `mailcover`, 0600) und mailcover neu starten. Die Owner-Keys
stecken in der Datei und gelten weiter. Ohne Backup: jeden Alias aus Bitwarden wieder eintragen,
`mc new --to du@gmail.com <alias>`. Ohne `MAILCOVER_OWNER_KEY` (Docker, direkter Aufruf)
würfelt `init` einen Owner-Key und zeigt ihn einmal an.

## Docker (Alternative)

`FROM scratch`, nur das statische Programm und die CA-Zertifikate. UID 65532, rootless, `read_only`,
`cap_drop: ALL`, `no-new-privileges`, keine Docker-Logs. Beschreibbar ist nur das Volume mit Tabelle und
TLS-Schlüssel.

TLS 1.3 bietet `X25519MLKEM768` an, SSH erlaubt nur `mlkem768x25519` und Verwandte.

## Bewusst nicht drin

Weboberfläche, Konten, Bitwarden-API, Antworten unter dem Alias, Spamfilter, Statistiken, Logs, Snapshots der VM.

## Offen

* DANE ausgehend: Ziele, die nur per DANE erreichbar sind, bekommen derzeit `451`.
* MTA-STS-Policies liegen nur im RAM; nach einem Neustart greift der Schutz erst nach dem nächsten Abruf.
* Homelab ohne öffentliche IP: blindes Gateway über WireGuard.
* Eigener DNS-Resolver mit DNSSEC (Unbound).
* SPF/DMARC eingehend prüfen, gefälschte Absender ablehnen.
* Öffentliche Version mit Selbstbedienung über SSH und Bezahlung mit Monero: [docs/v2-plan.md](docs/v2-plan.md).

## Für Nicht-Informatiker

[docs/mailcover-einfach-erklaert.excalidraw](docs/mailcover-einfach-erklaert.excalidraw), in [excalidraw.com](https://excalidraw.com) öffnen.

## Entwicklung

```bash
go test -race ./...
```

Lizenz: AGPL-3.0
