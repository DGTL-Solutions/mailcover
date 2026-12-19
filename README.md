# mailcover

Zero-Knowledge-Mailaliasse zum Selberhosten. Ein Go-Programm. Keine Datenbank, keine Logs, keine Queue,
keine Backups. Gespeichert wird eine Datei von 1,3 MB, die ohne den Alias wie Zufall aussieht.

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
* **Owner-Key:** Welche Fächer frei sind, steht verschlüsselt im Dateikopf. Öffnen kann ihn nur der
  Owner-Key, den `init` einmal ausgibt und der nur bei dir liegt. Gebraucht für `new` und `off`, nie zum
  Weiterleiten.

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
3. Die Mail liegt nur im RAM, höchstens 25 MB.
4. Noch während der Verbindung geht sie an den MX des Ziels, nur mit TLS und gültigem Zertifikat, bei
   MTA-STS nur an erlaubte MX. Der Absender bekommt `250` erst, wenn das Ziel `250` sagt. Sonst `550` oder
   `451`, dann versucht er es selbst erneut.
5. Die Mail wird nicht verändert, die DKIM-Signatur des Absenders bleibt gültig. Bounces an den
   Envelope-Absender `b-…@domain` und an `postmaster@` werden angenommen und verworfen.

## Installation auf Proxmox

```bash
scp -r mailcover root@proxmox:/root/ && ssh root@proxmox
cd /root/mailcover
IP=203.0.113.10/32 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
SSH_KEY=/root/.ssh/id_ed25519.pub MGMT_CIDR=10.8.0.0/24 DOMAIN=mailcover.de \
  ./deploy/proxmox/create-vm.sh
```

Debian-13-VM mit 1 vCPU, 1 GB RAM und 8 GB Platte. Ballooning, KSM, Backup und Replikation sind aus.
Die Firewall lässt rein nur 25 (alle) und 22 (nur `MGMT_CIDR`) durch, raus nur 25, 53, 80/443 und 123.
Rootless Docker, Journal nur im RAM, keine Core Dumps. Danach einmalig:

```bash
ssh admin@203.0.113.10
sudo -iu mailcover
cd ~/mailcover
docker compose run --rm mailcover init                  # Owner-Key in Bitwarden sichern
docker compose run --rm mailcover dns 203.0.113.10      # Einträge setzen, DNSSEC an, PTR beim Provider
docker compose up -d
```

Auf einem vorhandenen Debian-Server: `sudo ./deploy/install.sh mailcover.de`.
Voraussetzung ist eine öffentliche IP mit Port 25 rein und raus und ein PTR auf den MX-Namen.

## Bedienung

```bash
mc() { docker compose exec -T -e MAILCOVER_OWNER_KEY=- mailcover /mailcover "$@"; }

mc new --to du@gmail.com          # neuer Alias, Owner-Key über stdin
mc off <alias>                    # löschen
docker compose exec mailcover /mailcover to <alias> --to neu@x.de
docker compose exec mailcover /mailcover check <alias>
```

Vom Mac aus, der Owner-Key kommt aus Bitwarden über stdin und taucht in keiner Prozessliste auf:

```bash
mc-new() {
  bw get password mailcover-owner-key | ssh admin@mx.mailcover.de \
    "sudo -iu mailcover docker compose -f /home/mailcover/mailcover/docker-compose.yml \
     exec -T -e MAILCOVER_OWNER_KEY=- mailcover /mailcover new --to ${1:-du@gmail.com}" \
  | tee /dev/tty | tr -d '\n' | pbcopy
}
```

**Neue VM, alte weg:** Es gibt keine Backups. Neue VM aufsetzen, `init`, dann jeden Alias aus Bitwarden
wieder eintragen: `mc new --to du@gmail.com <alias>`.

## Container

`FROM scratch`, nur das statische Programm und die CA-Zertifikate. UID 65532, rootless, `read_only`,
`cap_drop: ALL`, `no-new-privileges`, keine Docker-Logs. Beschreibbar ist nur das Volume mit Tabelle und
TLS-Schlüssel. TLS 1.3 bietet `X25519MLKEM768` an, SSH erlaubt nur `mlkem768x25519` und Verwandte.

## Bewusst nicht drin

Weboberfläche, Konten, Bitwarden-API, Antworten unter dem Alias, Spamfilter, Statistiken, Logs, Backups.

## Offen

* DANE ausgehend: Ziele, die nur per DANE erreichbar sind, bekommen derzeit `451`.
* Homelab ohne öffentliche IP: blindes Gateway über WireGuard.
* Eigener DNS-Resolver mit DNSSEC (Unbound).

## Entwicklung

```bash
go test -race ./...
```

Lizenz: AGPL-3.0
