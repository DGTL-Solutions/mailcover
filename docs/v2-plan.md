# mailcover v2: Selbstbedienung über SSH, bezahlt mit Monero

Stand: 20.12.2026, Fassung 3. Fassung 1 wurde von zwei unabhängigen Prüfern angegriffen (Sicherheit und
Datenschutz, technische Machbarkeit), Fassung 2 vom Sicherheitsprüfer ein zweites Mal. Alle Befunde sind
eingearbeitet, Abschnitt 15 listet sie auf.
Oberste Priorität ist Zero Knowledge.

## 1. Ziel

Jeder kann mailcover ohne Konto, Passwort oder Namen nutzen. Wer einen SSH-Schlüssel hat und mit Monero
bezahlt, legt Tarn-Adressen selbst an, am Mac per Terminal oder am iPhone per Kurzbefehl. Der Server weiß
nichts, was er nicht für die laufende Mail braucht, und auf der Platte liegt nichts Lesbares.

**Nicht-Ziele:** Weboberfläche, Passwörter, Antworten unter dem Alias, Abos, Wiederherstellung über die
Mail-Adresse, Statistiken, Logs, Spamfilter mit Inhaltsprüfung.

## 2. Entscheidungen

| Thema | Entscheidung |
|---|---|
| Identität | Der SSH-Schlüssel ist das Konto. Kein Konto-Schlüssel, kein Passwort. Empfohlen und von `mc` und Kurzbefehl so eingerichtet: ein eigener Schlüssel nur für mailcover |
| SSH-Server | In mailcover eingebaut, `golang.org/x/crypto/ssh`, Port 22 auf `ssh.mailcover.de` |
| Website | Statisch bei Cloudflare Pages auf `mailcover.de` und `www`, nicht auf der VM |
| Admin | OpenSSH auf Port 2222, nur vom Proxmox-Host |
| Platte | Komplett verschlüsselt (LUKS), entsperrt über einen Tang-Server außerhalb des Proxmox-Hosts |
| Bezahlung | Monero über Gutscheine, Einmalzahlung, kein Abo |
| Preise | 20 Aliasse 5 €, 100 Aliasse 15 €. Fest in XMR, Admin passt gelegentlich an |
| Guthaben | Ein Punkt pro angelegtem Alias, Löschen gibt nichts zurück |
| Bestätigung | Der Nutzer schickt eine Mail an mailcover, geprüft per DKIM. mailcover verschickt nie eigene Mails |
| Ziele | Ein Alias leitet nur an eine bestätigte Adresse seines Kontos, höchstens 3 pro Konto |
| Monero | Eigener gekürzter Node und Wallet nur zum Ansehen, beide als rootless Podman-Container in der VM |
| Abhängigkeiten | Go-Standardbibliothek und `golang.org/x/crypto`. Sonst nichts im Go-Code |

## 3. Bedrohungsmodell

Zwei Schutzschichten. **Schicht 1:** Die ganze Platte der VM ist mit LUKS verschlüsselt. Den Schlüssel gibt
beim Start ein Tang-Server auf einem anderen Rechner frei (Abschnitt 12). Sie schützt gegen eine Platte oder
Kopie, die abseits des Proxmox-Hosts landet und Tang nicht erreicht. Gegen jemanden, der den Proxmox-Host selbst übernimmt,
schützt sie nicht: Er kann eine Kopie der VM mit gleicher IP starten oder den Schlüssel aus dem RAM lesen.
**Schicht 2:** Die Dateien selbst sind so gebaut, dass sie auch entschlüsselt fast nichts verraten, und
Änderungen überschreiben die betroffenen Plätze an Ort und Stelle.

| Angreifer | erfährt | erfährt nicht |
|---|---|---|
| Dieb einer Platte oder Kopie, die Tang nicht erreicht | nichts (Schicht 1) | alles andere |
| Wer die entschlüsselte Datei hat, aber keinen Alias und keinen öffentlichen SSH-Schlüssel | Anzahl belegter Plätze, offenes Guthaben gesamt, Umsatz aus der Wallet | Ziele, Aliasse, Konten, wer was bezahlt hat |
| dazu einen öffentlichen SSH-Schlüssel | ob dieser Schlüssel ein Konto hat, dessen Guthaben und Zahl der Adressen | die Adressen (nur raten gegen Argon2id), die Aliasse |
| dazu einen Alias | das Ziel dieses Alias | welches Konto, andere Aliasse |
| Absender, Shop | nur die Tarn-Adresse | Ziel, Konto, andere Aliasse |
| Jemand im Internet | dass es den Dienst gibt | ob ein fremder Schlüssel ein Konto hat |
| Übernahme des Wallet-Containers | eingehende Zahlungen mit Betrag | Gutscheine, Konten, Mails |
| Übernahme der laufenden VM oder des Proxmox-Hosts | alles, was gerade durchläuft und im RAM liegt, dazu Schicht 2 | Ziele vergangener Mails, Aliasse, die er nicht kennt |

**Bekannte Restrisiken, bewusst akzeptiert:**
- Der laufende Server sieht bei `verify` die Absenderadresse und bei jeder Mail das Ziel.
- DKIM beweist die Domain, nicht das Postfach. Wer bei einem Anbieter mit fremdem Absender signiert senden
  darf (geteiltes Hosting, Kollegen in Firmen), kann eine Adresse dieser Domain bestätigen.
- DKIM-Schlüssel großer Anbieter (gmail.com, outlook.com) stehen in nicht signierten DNS-Zonen. Ein
  Angreifer im Netzpfad der VM könnte sie fälschen. Der eigene rekursive Resolver erschwert das, verhindert
  es aber nicht.
- Wer den Proxmox-Host übernimmt, hat Schicht 1 überwunden. Für ihn bleibt nur Schicht 2.
- Wer seinen öffentlichen SSH-Schlüssel auch anderswo nutzt (GitHub), macht sein Konto für jemanden mit
  entschlüsselter Datei auffindbar. Deshalb der eigene Schlüssel.

## 4. Ablauf für Nutzer

```
ssh ssh.mailcover.de buy 20             # Zahladresse, Betrag, Gutschein g20-…
                                        # zahlen, nach 10 Bestätigungen (ca. 20 Min.) gültig
ssh ssh.mailcover.de redeem <gutschein> # Konto entsteht, 20 Guthaben
ssh ssh.mailcover.de verify             # zeigt v-…@mailcover.de und einen Betreff-Code
                                        # dorthin eine Mail von der echten Adresse, Betreff genau der Code
ssh ssh.mailcover.de new du@gmail.com   # Tarn-Adresse
ssh ssh.mailcover.de off <alias>        # löschen
ssh ssh.mailcover.de status             # Guthaben, Zahl der Adressen und Geräte
ssh ssh.mailcover.de forget du@gmail.com # danach lassen sich Aliasse an diese Adresse nicht mehr löschen
ssh ssh.mailcover.de link               # Code für ein weiteres Gerät
ssh ssh.mailcover.de link <code>        # auf dem neuen Gerät
ssh ssh.mailcover.de keys | revoke <n>  # Geräte anzeigen und entfernen
ssh ssh.mailcover.de help
```

- Unbekannte Schlüssel dürfen nur `help`, `buy`, `redeem` und `link <code>`. Ihre Antworten sehen für jeden
  Schlüssel gleich aus.
- Antworten sind kurze Textzeilen, Exit-Status 0 oder 1.
- `mc` legt beim ersten Aufruf `~/.ssh/mailcover` an und nutzt nur diesen Schlüssel (`IdentitiesOnly`).
- iPhone: drei signierte Kurzbefehle von der Website. „mailcover einrichten“ führt durch `buy`, öffnet die
  Wallet per `monero:`-Link, wartet, löst ein, ruft `verify` auf und öffnet die fertige Mail. Dazu „Neue
  Tarn-Adresse“ und „Tarn-Adresse löschen“.

## 5. Speicher

Eine einzige Datei `mailcover.bin` fester Größe mit drei Bereichen und einem Journal. Änderungen schreiben
nur die betroffenen Plätze, an Ort und Stelle (`pwrite`), unter `flock`:

1. alle neuen Plätze und der neue Kopf ins Journal (feste Größe, mit Prüfsumme), `fsync`
2. an ihre Stellen schreiben, `fsync`
3. Journal mit Zufall überschreiben, `fsync`

Nach einem Absturz wird ein gültiges Journal beim Start nachgeholt. So sind `redeem` (Gutschein und Konto) und
`new` (Alias und Konto) immer ganz oder gar nicht geschrieben, und es entstehen keine alten Kopien der Datei.

Alle Ableitungen: HKDF-SHA256 mit Salt `mailcover-v2` und Info mit Präfix `mailcover/v2/`. Alle Sätze:
id(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(k, Klartext, AD = id). Freie Plätze sind Zufall.

### 5.1 Kopf

- Magic `MCOVER03`, Größen der Bereiche
- Belegungs-Bitmaps der drei Bereiche und Summe des offenen Guthabens, verschlüsselt mit dem
  Datenschlüssel `dk`
- `dk` liegt in einer Datei im Datenordner (geschützt durch Schicht 1) und zusätzlich in bis zu 8
  Owner-Plätzen wie heute, damit der Admin per Owner-Key auch ohne die Datei herankommt

### 5.2 Aliasse

- 65.536 Plätze zu 328 Byte, wie v1: Klartext = Länge(1) ‖ Ziel(≤ 254) ‖ Füllung bis 256
- **Keine Konto-Marke.** Ein Alias verrät nicht, zu welchem Konto er gehört.
- `off` ist erlaubt, wenn Argon2id(Ziel des Alias) zu einer bestätigten Adresse des Kontos passt. Der
  Server sieht das Ziel ohnehin, sobald er den Satz mit dem Alias öffnet.
- **Altbestand v1:** Sätze werden unverändert übernommen (gleiches Format, Ableitung mit
  `mailcover-v1`) und auf zufällige Plätze verteilt. Nachschlagen probiert v2, dann v1. `new` prüft beide
  ids, damit kein Alias doppelt entsteht.

### 5.3 Konten

- 65.536 Plätze zu 192 Byte. Zwei Arten im selben Format:
- **Schlüssel-Satz:** id aus SHA-256 des SSH-Schlüssels im Wire-Format (`key.Marshal()`). Inhalt: Konto-ID,
  Geräte-Etikett (4 Byte Zufall). Etiketten verraten nichts über andere Schlüssel des Kontos.
- **Konto-Satz:** id und Schlüssel aus der Konto-ID (32 Byte Zufall). Inhalt: Guthaben(4) ‖
  3 × Argon2id(Adresse, Salt = Konto-ID, 16 Byte) ‖ 5 × Geräte-Etikett(4) ‖ Zähler.
- Argon2id m = 64 MiB, t = 3, p = 1. Höchstens 2 Berechnungen gleichzeitig, nur nach Anmeldung und
  Ratenprüfung.

### 5.4 Gutscheine

- 65.536 Plätze zu 64 Byte. id = HKDF(Gutschein, "voucher-id"), verschlüsselt mit HKDF(Gutschein,
  "voucher-key").
- Inhalt: schon gutgeschriebener Betrag in Piconero.
- Ein Gutschein ist bis 90 Tage nach der Blockhöhe seiner ersten Zahlung einlösbar, geprüft mit der genauen
  Höhe aus der Wallet. Admin-Gutscheine tragen ein signiertes Ablaufdatum.
- Freigabe ohne Öffnen: Im verschlüsselten Kopf steht neben dem Bitmap-Bit der Monat der Belegung. Frei wird
  ein Platz erst, wenn dieser Monat mindestens 4 Monate zurückliegt, also sicher nach Ablauf der Frist.

### 5.5 Kapazität

- `buy` verkauft nur, solange offenes Guthaben plus belegte Aliasse unter 80 % der Alias-Plätze liegen. Die
  Reserve deckt verkaufte, noch nicht eingelöste Gutscheine. Ein bezahltes `redeem` wird nie wegen Kapazität
  abgelehnt.
- Vergrößern geht ohne Aliasse: Sätze werden anhand ihrer id kopiert, die Bitmap wird erweitert.

## 6. SSH-Server

- `golang.org/x/crypto/ssh`, aktuell gehalten, govulncheck bei jedem Build.
- **Alle Verfahren ausdrücklich gesetzt**, weil die Bibliothek sonst SHA-1 anbietet:
  - Schlüsseltausch `mlkem768x25519-sha256`, `curve25519-sha256`
  - Chiffren `aes256-gcm@openssh.com`, `chacha20-poly1305@openssh.com` (nur AEAD, daher keine MACs)
  - Client-Signaturen `ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256`, `ecdsa-sha2-nistp256`
  - RSA ab 2048 Bit, im Callback geprüft
- **Host-Schlüssel:** Ed25519 und ECDSA P-256, 0600 im Datenordner. Fingerprints auf der Website, SSHFP im
  DNS (hilft nur Clients mit validierendem Resolver).
- **Anmeldung:** nur `VerifiedPublicKeyCallback`, der erst nach geprüfter Signatur läuft. Er nimmt jeden
  Schlüssel an und legt SHA-256(`key.Marshal()`) in `Permissions.Extensions`. Danach zählt nur dieser Wert
  aus `ServerConn.Permissions` (CVE-2024-45337). Ein Test spielt den Angriff nach. Kontosuche erst nach
  der Anmeldung.
- **Sitzung:** genau ein Kanal `session`, genau ein `exec`, Befehl höchstens 512 Byte ASCII. Alles andere
  wird mit `false` beantwortet, nicht mit Abbruch (macOS schickt `env`). Globale Anfragen verworfen,
  andere Kanäle mit `Prohibited` abgelehnt, `exit-status` vor dem Schließen.
- **Fristen:** Deadline 10 s bis zum Ende des Handshakes, Sitzung 30 s.
- **Grenzen:** 3 Anmeldeversuche, 5 Verbindungen pro IP (IPv6 pro /64), 100 gesamt, 20 neue pro IP und
  Minute in der App, nftables-Grenze passend dazu.
- Fuzzing für Befehls-Parser.

## 7. Bezahlung

### 7.1 Gutscheine

- `buy 20|100`: Gutschein = Paket ‖ 16 Byte Zufall, als `g20-…` oder `g100-…`.
- Zahl-ID = 8 Byte HKDF(Gutschein, "payment-id"). mailcover berechnet die integrierte Adresse selbst
  (Keccak aus `x/crypto/sha3`, Monero-Base58), ohne Wallet-Aufruf.
- Antwort: Adresse, Betrag, Gutschein, `monero:<adresse>?tx_amount=…`. Gespeichert wird beim Kauf nichts.
- `redeem`:
  1. Wallet synchron? Sonst „noch nicht bereit“, nie „nicht bezahlt“.
  2. Zahlungen zur Zahl-ID mit mindestens 10 Bestätigungen und `unlock_time = 0`, je Ausgabeschlüssel
     (Output Public Key) einmal gezählt, damit der „Burning Bug“ nichts doppelt zählt. Welche RPC-Antwort die
     Ausgabeschlüssel liefert, wird im Stagenet geklärt.
  3. Gutgeschrieben wird das Paket, sobald die Summe den Preis erreicht. Maßgeblich ist der niedrigere von
     aktuellem und vorigem Preis zur Blockhöhe der Zahlung. Der vorige Preis gilt 7 Tage nach einer Änderung.
  4. Ein zu kleiner Betrag bleibt stehen und kann aufgestockt werden. Überzahlung verfällt, das steht beim
     Kauf dabei.
- mailcover fragt die Wallet nach allen Zahlungen seit einer Höhe und filtert selbst. So erfährt die Wallet
  nicht, wann welcher Gutschein eingelöst wird.

### 7.2 Admin-Gutscheine

- Zum Verschenken. Signiert mit einem Ed25519-Schlüssel, der nie auf der VM liegt (Mac). Die VM kennt nur den
  öffentlichen Schlüssel. Verbrauch wird wie bei bezahlten Gutscheinen vermerkt.

### 7.3 Node und Wallet

- **Eigener gekürzter Node** (`monerod --prune-blockchain`) als rootless Podman-Container in der VM, etwa
  100 GB. Erst wenn er synchron ist, wird Geld angenommen. Ein fremder Node könnte einer Wallet nur zum
  Ansehen erfundene Zahlungen unterschieben.
- **Wallet** (`monero-wallet-rpc`), nur zum Ansehen, im zweiten Container. Wallet-Cache auf der Platte
  (Schicht 1 schützt ihn), damit nach einem Neustart nicht die ganze Kette neu gelesen wird.
  `--log-file /dev/null`.
- Offizielle Binärdateien, `hashes.txt` gegen den GPG-Schlüssel von binaryFate geprüft
  (81AC 591F E9C4 B65C 5806 AFC3 F0AF 4D46 2A0B DF92).
- Container: eigener Benutzer `monero` mit subuid/subgid und Linger, Dateisystem nur lesend außer Daten,
  keine Capabilities, `no-new-privileges`, Speichergrenzen.
- Wallet-RPC auf 127.0.0.1 mit `--rpc-login`. nftables im Output-Hook, vor `oif lo accept`: zum RPC-Port
  nur `meta skuid mailcover`, vom Benutzer `monero` nur der Node-P2P-Verkehr und der Weg Wallet zu Node.
- mailcover nutzt nur lesende Aufrufe: `get_height`, `get_bulk_payments` und, falls für die Ausgabeschlüssel
  nötig, `get_transfer_by_txid`.
- Vor jedem Monero-Hardfork (FCMP++/Carrot) im Stagenet nachtesten. Integrierte Adressen bleiben laut
  Carrot-Spezifikation erhalten.

## 8. Bestätigung der Zieladresse

1. `verify`: Token T (16 Byte) und Code C (10 Zeichen Base32). Im RAM: T → (Konto-ID, C),
   30 Minuten, einmal benutzbar, höchstens 2 offen pro Konto.
2. Der Nutzer schickt eine Mail an `v-<T>@mailcover.de` mit Betreff genau `mailcover C`. SMTP nimmt `RCPT v-…` nur an,
   wenn T im RAM steht. Mail höchstens 64 KB.
3. Prüfung, alles muss stimmen:
   - Umschlag-Absender nicht leer
   - je genau ein `From`, `To`, `Subject`, `Date`. `To` enthält `v-<T>@mailcover.de`. Steht `To` in `h=`, muss es
     die signierte Instanz sein (sonst könnte eine signierte Mail an jemand anderen umgeleitet werden). `From` mit `net/mail` gelesen, genau eine Adresse, nur ASCII,
     keine Gruppen, keine Anführungszeichen im lokalen Teil
   - `Subject` ist genau `mailcover C`, Groß- und Kleinschreibung egal. Damit scheitern Abwesenheitsnotizen, Helpdesk-Bestätigungen und „Re:“-Antworten,
     mit denen ein Angreifer sonst fremde Adressen bestätigen könnte
   - keiner dieser Header: `Auto-Submitted` außer `no`, `Precedence: bulk|junk|list`, `List-Id`,
     `In-Reply-To`, `References`
   - höchstens 5 DKIM-Signaturen. Gezählt wird nur eine gültige Signatur, deren `d=` gleich der From-Domain
     oder einer Elterndomain ist. Sie muss `From` und `Subject` in `h=` haben, darf kein `l=` haben, `x=`
     wird beachtet
   - Frische: `t=` höchstens 1 Stunde alt, oder ohne `t=` ein signierter `Date` innerhalb von 1 Stunde
   - Verfahren `rsa-sha256` (RSA ab 1024 Bit) oder `ed25519-sha256`, Kanonisierung relaxed oder simple
4. Bestanden: Argon2id(From-Adresse) ins Konto, T löschen, `250`. Sonst `550`.

Microsoft signiert `To` nicht. Für solche Absender bleibt ein Restrisiko: Wer das Opfer dazu bringt, eine Mail
mit Betreff `mailcover C` an den Angreifer zu schicken, kann sie weiterreichen. Das Wort mailcover im Betreff
macht den Trick für das Opfer sichtbar. Frische und Einmaligkeit kommen aus T und C.

**Eine Schreibweise für Adressen** bei `verify`, `new`, `off`, `forget`: alles klein, nur ASCII, genau ein
`@`, keine Anführungszeichen. Plus-Adressen und Punkte bleiben, wie sie sind: `du+shop@gmail.com` muss
selbst bestätigt werden.

**Elterndomain ohne Public-Suffix-Liste:** Wer mit `d=X` signiert, kontrolliert das DNS von X und damit
auch alle Unterdomains.

**DNS:** Eigener rekursiver Resolver (Unbound, ohne Weiterleitung, Container im Host-Netz). mailcover fragt
nur ihn über 127.0.0.1:53. Kein zentraler Resolver sieht so, welche Domains mailcover nachschlägt.

## 9. Mailfluss und Missbrauch

- Ein Alias leitet nur an eine bestätigte Adresse seines Kontos weiter.
- **Keine eigene DMARC-, SPF- oder Blocklisten-Prüfung.** Das Ziel prüft DMARC selbst, und weil mailcover
  während der Verbindung weiterleitet, geht seine Ablehnung direkt an den Absender zurück. Blocklisten
  würden Absender-IPs an Dritte melden und sind für bezahlte Dienste lizenzpflichtig. ARC folgt später.
- **Opfer-Notbremse:**
  - `abuse@` und `postmaster@` gehen an die Adresse des Admins.
  - `stop-<alias>@mailcover.de`: Eine Mail vom Ziel dieses Alias, mit denselben Regeln wie in Abschnitt 8
    (`To` enthält die stop-Adresse, Betreff `mailcover stop`), löscht den Alias. `X-Mailcover-Alias` zeigt jedem Empfänger den Alias.
  - Admin kann jeden Alias löschen, den er kennt.
- **Grenzen, nur im RAM:**

| Grenze | Wert |
|---|---|
| zugestellte Mails pro Alias | 50 pro Stunde |
| zugestellte Mails pro Zieladresse | 300 pro Stunde |
| gleichzeitige Zustellungen pro Zieladresse, pro MX-IP, gesamt | 1, 1, 16 |
| Speicher für Mails in Zustellung | 256 MB, Plätze nach Größe vergeben |
| Zustellfrist pro MX, gesamt | 2 Min., 5 Min. |
| Abbruch bei zu langsamem Ziel | unter 1 KB/s nach 30 s |
| neue Aliasse pro Konto | 20 pro Tag |
| `buy`, `redeem`, `link <code>` pro IP | je 10 pro Stunde |
| `verify` pro Konto | 5 pro Tag |
| Geräte pro Konto | 5 |

Die Konto-Grenzen bei Zustellungen brauchen keine Verbindung vom Alias zum Konto auf der Platte: Der Server
kennt das Konto nicht, er begrenzt pro Zieladresse. Da ein Konto nur an seine bestätigten Adressen
weiterleiten darf, wirkt das wie eine Konto-Grenze.

## 10. Geräte

- `link` auf einem Gerät mit Konto: Code mit 64 Bit (13 Zeichen Base32), im RAM 10 Minuten.
- `link <code>` auf einem neuen Gerät: legt einen Schlüssel-Satz mit derselben Konto-ID an. Abgelehnt, wenn
  der Schlüssel schon ein Konto hat. Grenzen pro IP und gesamt.
- `keys` zeigt die Etiketten der Geräte, das eigene markiert. `revoke <n>` sperrt ein Etikett im Konto-Satz;
  der zugehörige Schlüssel-Satz wird bei seiner nächsten Anmeldung abgewiesen und gelöscht. Das letzte bleibt.

## 11. Admin

- OpenSSH auf Port 2222, nur vom Proxmox-Host. SELinux kennt 2222 auf FCOS nicht: Ein CIL-Modul in der Butane-Datei
  ordnet den Port `ssh_port_t` zu. Proxmox-Konsole bleibt als Notzugang.
- Admin-Befehle mit Owner-Key: Alias an beliebiges Ziel, Alias löschen, Konto direkt anlegen
  (`mc account <öffentlicher-schlüssel> <adresse> <guthaben>`), Gutscheine signieren (auf dem Mac).
- CLI und Server schreiben nach demselben Muster: Sperre, laden, ändern, atomar ersetzen. Der Server lädt
  nach jeder fremden Änderung neu.

## 12. Betrieb

- **Verschlüsselung:** Fedora CoreOS mit LUKS für die Root-Platte (`boot_device.luks.tang` in Butane).
  Tang läuft auf einem Rechner außerhalb des Proxmox-Hosts (kleiner VPS bei einem anderen Anbieter oder der Mac mini
  über WireGuard) und antwortet nur der VM. Tang erfährt dabei nichts über den Schlüssel. Zweiter Schlüssel
  als Passphrase offline in Bitwarden. Ist Tang nicht erreichbar, startet die VM nicht. Absender versuchen es
  bis zu 5 Tage erneut.
- **Keine Geheimnisse in der Butane- oder Ignition-Datei.** Sie liegt unverschlüsselt auf dem Proxmox-Host. Ansehen-Schlüssel,
  `dk`, Owner-Plätze, RPC-Zugang und Host-Schlüssel entstehen oder kommen erst nach dem ersten Start auf die
  verschlüsselte Platte.
- **Keine Snapshots oder Backups** der VM auf dem Proxmox-Host (`backup=0`, keine ZFS-Snapshots des Volumes).
- **Tang meldet jede Anfrage** per Push an den Admin. Eine Anfrage außerhalb eines geplanten Neustarts
  (Zincati-Fenster 03:30) ist ein Alarm.
- **VM:** 4 GB RAM, 2 vCPU, 160 GB Platte. mailcover `MemoryMax=512M`, `GOMEMLIMIT=400MiB`, Wallet 768 MB,
  Node 2 GB.
- **Firewall rein:** 25 und 22 offen, 2222 nur vom Proxmox-Host, Monero-P2P eingehend zu.
- **Firewall raus:** wie heute, dazu Monero-P2P nur für `monero`, DNS nur für Unbound.
- **Kein Backup**, wie bisher. Folge: Geht die Platte verloren, sind Aliasse und Guthaben weg. Das steht in den
  Bedingungen. Wer will, kann später verschlüsselte Kopien ergänzen, sie verraten durch Schicht 2 nichts.
- Updates: Zincati wie heute, mailcover per `scp`, Container-Images versioniert.

## 13. Bauabschnitte

1. **Vorab-Tests (je ein Tag):**
   - Mini-SSH-Server in Go gegen iPhone-Kurzbefehle: Schlüsseltausch, Host-Schlüssel, Verhalten bei Exit 1
   - echte DKIM-Header von Gmail, iCloud, Outlook, GMX, web.de, Proton und Yahoo sammeln und die Regeln aus
     Abschnitt 8 dagegen prüfen
   - FCOS mit LUKS und Tang in einer Test-VM
2. **Neuaufbau der VM** mit LUKS und Tang, 4 GB, 160 GB. Tabelle umziehen.
3. **Speicher MCOVER03:** eine Datei, drei Bereiche, Migration aus v1, Admin-Befehle, Admin-Gutscheine.
4. **SSH-Server** auf Port 22, OpenSSH auf 2222. Bestehende Nutzer (etwa iPhone-Kurzbefehle) werden per `mc account` als Konten
   angelegt, ihre bisherigen Befehle `new` und `off` funktionieren weiter. mcuser entfällt erst danach.
5. **DKIM-Prüfung**, `verify`, `forget`, `stop-…@`, Unbound.
6. **Rechtliches klären**, bevor Geld angenommen wird: Gewerbe, Steuern, TKG, Impressum, Bedingungen.
7. **Monero:** Node synchronisieren, Wallet, `buy` und `redeem`, alles erst im Stagenet.
8. **Website und Kurzbefehle.**
9. **Unabhängige Prüfung** des fertigen Codes, Fuzzing, dann Start.

Jeder Abschnitt: Tests, `go vet`, staticcheck, govulncheck, Race-Detector.

## 14. Offen

- Welcher Rechner Tang betreibt (anderer Anbieter oder Mac mini)
- Ob iPhone-Kurzbefehle mit Exit-Status 1 die Ausgabe noch zeigen
- Ob Cake Wallet auf dem iPhone `monero:`-Links öffnet

## 15. Was die Prüfung geändert hat

| Befund | Änderung |
|---|---|
| Abwesenheitsnotizen und Helpdesks hätten fremde Adressen bestätigt (kritisch) | Betreff-Code muss exakt stimmen, automatische Mails abgelehnt |
| Alte signierte Mail plus angehängter `To` hätte gereicht (kritisch) | genau ein Header je Art, nur ausgerichtete Signatur zählt, `l=` verboten |
| Microsoft signiert `To` nicht, Outlook-Nutzer wären ausgesperrt (blockierend) | Prüfung über Betreff statt `To` |
| Fremder Monero-Node kann Zahlungen vortäuschen (blockierend) | eigener Node vor dem ersten Euro |
| Bauabfolge hätte bestehende iPhones lahmgelegt (blockierend) | Konten per Admin anlegen, alte Befehle bleiben |
| Konto-Marke im Alias verband Aliasse eines Kontos | Marke gestrichen, `off` über bestätigte Adresse |
| Alte Dateiversionen auf der Platte zeigen, was sich zusammen geändert hat | LUKS mit Tang für die ganze Platte |
| Belegung und Umsatz für Plattendiebe lesbar | LUKS mit Tang |
| Gutschein und Konto in zwei Dateien, Absturz dazwischen | eine Datei, ein Umbenennen |
| Teilzahlungen und Preiswechsel hätten Geld verschluckt | Paket im Gutschein, Betrag aufstockbar, niedrigerer Preis gilt |
| Zahlungen mit Sperrfrist, doppelte Zählung | nur `unlock_time = 0`, je Transaktion einmal |
| Wallet erfuhr, wann welcher Gutschein eingelöst wird | Abfrage aller Zahlungen, Filter in mailcover |
| Ein Kunde mit langsamem Ziel-MX hätte alle blockiert | Grenzen pro Zieladresse, pro Domain und kürzere Fristen |
| Argon2id hätte unter Last den Speicher gesprengt | höchstens 2 gleichzeitig, mehr RAM |
| Opfer konnten nichts tun | `abuse@` an Admin, `stop-…@`, Admin-Löschung |
| Link-Codes zu kurz, keine Geräteverwaltung | 64 Bit, `keys` und `revoke` |
| Gutschein-Plätze wären für immer voll | Einlösefrist 90 Tage, danach frei |
| Mehr Guthaben verkauft als Plätze da | Summe des offenen Guthabens im Kopf, `buy` lehnt ab |
| SHA-1 in den Standardeinstellungen der SSH-Bibliothek | alle Verfahren ausdrücklich gesetzt |
| Spamhaus für bezahlte Dienste nicht frei | keine Blocklisten |
| Eigene DMARC-Prüfung zu groß und fehleranfällig | entfällt, das Ziel prüft und lehnt direkt ab |
| Tang schützt nicht gegen jemanden, der den Proxmox-Host übernimmt (2. Runde) | ehrlich in Abschnitt 3, Tang meldet jede Anfrage, keine Snapshots |
| Umbenennen ganzer Dateien hinterließ alte Kopien (2. Runde) | Plätze an Ort und Stelle schreiben, mit Journal |
| Ohne `To`-Prüfung ließ sich eine signierte Mail umleiten (2. Runde) | `To` muss den Token enthalten, signiert wenn in `h=` |
| Zustellgrenzen pro Domain mit wenigen Domains zu umgehen (2. Runde) | pro MX-IP, 16 gesamt, Mindesttempo |
| 90-Tage-Frist mit grobem Monat erlaubte doppeltes Einlösen (2. Runde) | Frist nach Blockhöhe, Platz erst nach 4 Monaten frei, Admin-Gutscheine mit Ablauf |
| Je Transaktion zählen verhindert den Burning Bug nicht (2. Runde) | je Ausgabeschlüssel zählen |
| Hashes der Geräteschlüssel verbanden Geräte (2. Runde) | zufällige Etiketten |
| Geheimnisse hätten in der Ignition landen können (2. Runde) | erst nach dem Start auf die verschlüsselte Platte |
| Kapazitätsgrenze hätte bezahlte Gutscheine abgelehnt (2. Runde) | Verkauf bis 80 %, Einlösen immer |
| `ssh mailcover.de` kollidiert mit der Website | SSH auf `ssh.mailcover.de` |
| Wallet auf tmpfs hätte nach jedem Neustart stundenlang gelesen | Cache auf der verschlüsselten Platte |
| Port 2222 von SELinux blockiert | CIL-Modul |
| RSA ab 3072 hätte gängige Schlüssel ausgesperrt | RSA ab 2048, ECDSA P-256 erlaubt |
