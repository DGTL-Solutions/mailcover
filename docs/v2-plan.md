# mailcover v2: Selbstbedienung über SSH, bezahlt mit Monero

Stand: 20.12.2026, Fassung 5. Fassung 1 wurde von zwei unabhängigen Prüfern angegriffen (Sicherheit und
Datenschutz, technische Machbarkeit), Fassung 2 vom Sicherheitsprüfer ein zweites Mal. Alle Befunde sind
eingearbeitet, Abschnitt 16 listet sie auf.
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
| Platte | Keine Vollverschlüsselung (zu umständlich im Betrieb). Der Schutz liegt in den Dateien selbst |
| Bezahlung | Monero über Gutscheine, Einmalzahlung, kein Abo |
| Preise | 20 Aliasse 5 €, 100 Aliasse 15 €. Fest in XMR, Admin passt gelegentlich an |
| Guthaben | Ein Punkt pro angelegtem Alias, Löschen gibt nichts zurück |
| Bestätigung | Der Nutzer schickt eine Mail an mailcover, geprüft per DKIM. mailcover verschickt nie eigene Mails |
| Ziele | Ein Alias leitet nur an eine bestätigte Adresse seines Kontos, höchstens 3 pro Konto |
| Monero | Zwei Wallets nur zum Ansehen an zwei unabhängigen fremden Nodes, rootless Podman-Container in der VM. Eine Zahlung zählt nur, wenn beide sie sehen. Kein eigener Node |
| Pull | Wahlweise: Mails an Pull-Aliasse gehen nicht weiter, sondern werden beim Empfang an den Ed25519-Schlüssel verschlüsselt (age) und 72 h zum Abholen gehalten. 30 € im Jahr, 20 Aliasse inklusive, ohne Zieladresse. Abschnitt 17 |
| Abhängigkeiten | Go-Standardbibliothek und `golang.org/x/crypto`. Sonst nichts im Go-Code |

## 3. Bedrohungsmodell

Die Platte ist nicht verschlüsselt. Den Schutz tragen die Dateien selbst: Ohne Alias oder öffentlichen
SSH-Schlüssel verraten sie keine Ziele, Aliasse oder Konten. Änderungen überschreiben die betroffenen Plätze
an Ort und Stelle, statt neue Kopien der Datei anzulegen.

| Angreifer | erfährt | erfährt nicht |
|---|---|---|
| Dieb der Platte, von Snapshots oder Backups, ohne Alias und ohne öffentlichen SSH-Schlüssel | Anzahl belegter Plätze, offenes Guthaben gesamt, Umsatz und Zahlungszeitpunkte aus der Wallet | Ziele, Aliasse, Konten, wer was bezahlt hat |
| dazu einen öffentlichen SSH-Schlüssel | ob dieser Schlüssel ein Konto hat, dessen Guthaben und Zahl der Adressen | die Adressen (nur raten gegen Argon2id), die Aliasse |
| dazu einen Alias | das Ziel dieses Alias | welches Konto, andere Aliasse |
| Absender, Shop | nur die Tarn-Adresse | Ziel, Konto, andere Aliasse |
| Jemand im Internet | dass es den Dienst gibt | ob ein fremder Schlüssel ein Konto hat |
| Übernahme des Wallet-Containers | eingehende Zahlungen mit Betrag | Gutscheine, Konten, Mails |
| Übernahme der laufenden VM oder des Proxmox-Hosts | alles, was gerade durchläuft und im RAM liegt, dazu alles aus der ersten Zeile | Ziele vergangener Mails, Aliasse, die er nicht kennt |

**Bekannte Restrisiken, bewusst akzeptiert:**
- Der laufende Server sieht bei `verify` die Absenderadresse und bei jeder Mail das Ziel.
- DKIM beweist die Domain, nicht das Postfach. Wer bei einem Anbieter mit fremdem Absender signiert senden
  darf (geteiltes Hosting, Kollegen in Firmen), kann eine Adresse dieser Domain bestätigen.
- DKIM-Schlüssel großer Anbieter (gmail.com, outlook.com) stehen in nicht signierten DNS-Zonen. Ein
  Angreifer im Netzpfad der VM könnte sie fälschen. Der eigene rekursive Resolver erschwert das, verhindert
  es aber nicht.
- Ohne Vollverschlüsselung sieht ein Dieb der Platte, wie viele Plätze belegt sind und wie viel umgesetzt
  wurde. Wer welche Adresse nutzt und wer gezahlt hat, sieht er nicht.
- Zwei fremde Nodes, die sich absprechen, könnten Zahlungen vortäuschen. Der Schaden wären verschenkte
  Aliasse.
- Wer seinen öffentlichen SSH-Schlüssel auch anderswo nutzt (GitHub), macht sein Konto für jemanden mit
  der Datei auffindbar. Deshalb der eigene Schlüssel.
- Wer den Netzverkehr der VM sieht (Hoster, Netzpfad), kann eingehende und ausgehende Mails zeitlich
  zuordnen und so einen Alias einem Ziel zuordnen, ohne den Server anzufassen. Bei wenig Verkehr ist das
  leicht.
- Der Mailanbieter des Nutzers sieht alle seine Aliasse, weil jede Mail mit Alias bei ihm ankommt.
- Wer die Datei, auch aus einem Backup, und einen Alias hat, liest das Ziel dieses Alias. Behörden kennen
  Aliasse oft aus einer Beschwerde. Geschützt ist die Gesamtheit, nicht der einzelne bekannte Alias.
- Wer Datei und öffentlichen Schlüssel hat, kann mit einem Versuch prüfen, ob eine vermutete Adresse zum
  Konto gehört. Argon2id schützt nur gegen das Auslesen aller Adressen.
- Wer zwei Backups (oder Snapshots) vergleicht, sieht, welche Plätze sich zusammen geändert haben, etwa
  zwei Aliasse, die in derselben Minute entstanden. Das Schreiben an Ort und Stelle begrenzt das auf die
  geänderten Plätze, verhindert es nicht.
- Wer das Ziel-Postfach mitliest (geteiltes Postfach, Familie, Firma), kann über `stop-…@` Aliasse dorthin
  löschen. Gewollt: Das Ziel entscheidet, ob es Post will.
- Der lokale Teil wird klein geschrieben verglichen (`Abc@` = `abc@`), wie bei fast allen Anbietern.
- Alle Pull-Aliasse eines Kontos zeigen auf dasselbe Postfach. Wer Datei und zwei Pull-Aliasse hat, sieht,
  dass sie zusammengehören, wie bei zwei Weiterleitungen an dieselbe Adresse.
- Grenzen je Alias und Ziel werden bei `RCPT` geprüft und nach `DATA` gezählt. Gleichzeitige Verbindungen
  können sie um wenige Mails überschreiten.
- Verbrauchte Gutscheine werden nach 5 Monaten vergessen, bezahlbar sind sie 90 Tage nach Blockhöhe. Nur
  wenn Blöcke über Monate deutlich langsamer kämen, könnte ein Gutschein zweimal zählen.
- `mc migrate` vor dem Start laufen lassen, nicht während Nutzer schon Aliasse löschen: Ein fortgesetzter Lauf
  holt einen in der Zwischenzeit gelöschten v1-Alias zurück.
- Eine zwischengespeicherte MTA-STS-Policy gilt bis `max_age`, auch wenn der Empfänger vorher eine neue
  veröffentlicht. Folge wäre eine verzögerte Zustellung, nie eine ungeschützte.
- DKIM-Prüfung nimmt RSA-Schlüssel ab 1024 Bit an, weil manche große Absender noch solche nutzen. Ein
  1024-Bit-Schlüssel ist für Staaten knackbar; der Schaden wäre eine fremd bestätigte Zieladresse.

## 4. Ablauf für Nutzer

```
ssh ssh.mailcover.de buy 20             # Zahladresse, Betrag, Gutschein g20-…
                                        # zahlen, nach 3 Bestätigungen (ca. 6 Min.) gültig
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
  Die Website zeigt als ersten Schritt dasselbe für reines `ssh`: eigener Schlüssel und ein `Host`-Eintrag mit
  `IdentitiesOnly yes`. Sonst bietet SSH dem Server alle Schlüssel an, auch den von GitHub, und GitHub
  veröffentlicht die Schlüssel jedes Nutzers.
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
- `dk` liegt in einer Datei im Datenordner und zusätzlich in bis zu 8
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
  Geräte-Etikett (4 Byte: Platz dieses Schlüssel-Satzes(2) ‖ seine id[:2], ältere Etiketten 4 Byte Zufall).
  Etiketten verraten nichts über andere Schlüssel des Kontos.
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
- **Kein Orakel:** Weil jeder Schlüssel angenommen wird, beantwortet der Server auch die Anfrage ohne
  Signatur für jeden Schlüssel gleich. Ob ein Schlüssel ein Konto hat, erfährt niemand, der nur den
  öffentlichen Schlüssel kennt. Ein Test prüft das mit einem fremden Schlüssel.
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
  2. Zahlungen zur Zahl-ID mit mindestens 3 Bestätigungen (bis 2026-12-20: 10) und `unlock_time = 0`, je Ausgabeschlüssel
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

- **Kein eigener Node.** Er bräuchte etwa 100 GB und viel RAM, für Beträge von 5 bis 15 €.
- **Zwei Wallets** (`monero-wallet-rpc`, nur zum Ansehen) in zwei Containern, jede an einem anderen
  bekannten fremden Node. TLS macht nicht die Wallet, sondern `mailcover nodeproxy` auf 127.0.0.1: Er
  verbindet nur zur festen IP des Nodes und prüft Zertifikat und Hostnamen gegen die System-CAs. Grund
  (im Stagenet und Mainnet getestet): Ein fester Fingerprint bricht bei jeder Erneuerung der
  Let's-Encrypt-Zertifikate, und mit CA-Datei prüft die Wallet den Hostnamen nicht, dann reicht jedes
  gültige Zertifikat. Die Wallet-Container selbst dürfen gar nicht ins Netz. Eine Zahlung zählt nur, wenn beide Wallets sie mit gleicher
  Transaktion, gleichem Betrag und gleicher Höhe melden. Ein einzelner böser Node kann so nichts vortäuschen.
- **Nodes**, festgelegt 2026-12-20 (beide Mainnet, gültiges TLS, verschiedene Betreiber und Länder):
  `NODE1=node.monerodevs.org:18089:192.99.8.110` (monerodevs, OVH Kanada) und
  `NODE2=monero.stackwallet.com:18081:15.204.197.8` (Stack Wallet, OVH USA). Ändert ein Betreiber die IP, stockt
  die Zahlungsprüfung, bis die Firewall angepasst ist (sicherer Fehler, keine falsche Zahlung).
  Bis 2026-12-20 war NODE2 xmr.cryptostorm.is, der Node fiel am ersten Verkaufstag aus (502).
  Cake Wallet verworfen: DNS-TTL 10 s, die IP wechselt wohl.
  Offen: mehrere Nodes je Wallet zum Ausweichen, damit ein Ausfall den Verkauf nicht anhält.
- Fremde Nodes sehen nur, dass Blöcke abgerufen werden. Welche Zahlung zu wem gehört, sehen sie nicht.
- Wallet-Cache auf der Platte, damit nach einem Neustart nicht die ganze Kette neu gelesen wird.
  `--log-file /dev/null`. Vor jeder Antwort „nicht bezahlt“ prüfen, ob beide Wallets synchron sind.
- Offizielle Binärdateien, `hashes.txt` gegen den GPG-Schlüssel von binaryFate geprüft
  (81AC 591F E9C4 B65C 5806 AFC3 F0AF 4D46 2A0B DF92).
- Container: eigener Benutzer `monero` mit subuid/subgid und Linger, Dateisystem nur lesend außer Daten,
  keine Capabilities, `no-new-privileges`, Speichergrenzen.
- Wallet-RPC auf 127.0.0.1 mit `--rpc-login`. nftables im Output-Hook, vor `oif lo accept`: zum RPC-Port
  nur `meta skuid mailcover`, vom Benutzer `monero` nur die zwei Node-Adressen.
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
    (`To` enthält die stop-Adresse, Betreff `mailcover stop <alias>`), löscht den Alias. Der Alias im Betreff
    bindet die Signatur an diesen Alias, auch wenn der Anbieter `To` nicht signiert. Weitergeleitete Mails
    tragen dafür `X-Mailcover-Stop` mit fertigem mailto-Link. `X-Mailcover-Alias` zeigt jedem Empfänger den Alias.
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
  der zugehörige Schlüssel-Satz wird gleich mit gelöscht (sein Platz steht im Etikett). Ältere Etiketten ohne
  Platz: der Satz wird bei der nächsten Anmeldung, bei `redeem` oder `link <code>` abgewiesen und gelöscht.
  Das letzte bleibt. `link` gibt je Konto 10 Codes am Tag aus, `revoke` geht 10-mal am Tag.

## 11. Admin

- OpenSSH auf Port 2222, nur vom Proxmox-Host. SELinux kennt 2222 auf FCOS nicht: Ein CIL-Modul in der Butane-Datei
  ordnet den Port `ssh_port_t` zu. Proxmox-Konsole bleibt als Notzugang.
- Admin-Befehle mit Owner-Key: Alias an beliebiges Ziel, Alias löschen, Konto direkt anlegen
  (`mc account <öffentlicher-schlüssel> <adresse> <guthaben>`), Gutscheine signieren (auf dem Mac).
- CLI und Server schreiben nach demselben Muster: Sperre, laden, ändern, atomar ersetzen. Der Server lädt
  nach jeder fremden Änderung neu.

## 12. Betrieb

- **Keine Geheimnisse in der Butane- oder Ignition-Datei.** Sie liegt auf dem Proxmox-Host. Ansehen-Schlüssel, `dk`,
  Owner-Plätze, RPC-Zugang und Host-Schlüssel entstehen oder kommen erst nach dem ersten Start auf die VM.
- **Keine ZFS-Snapshots** des Volumes auf dem Proxmox-Host.
- **VM:** 3 GB RAM, 2 vCPU, Platte wie heute plus etwa 5 GB. mailcover `MemoryMax=512M`,
  `GOMEMLIMIT=400MiB`, je Wallet 768 MB.
- **Firewall rein:** 25 und 22 offen, 2222 nur vom Proxmox-Host.
- **Firewall raus:** wie heute, dazu die zwei Node-Adressen nur für `monero`, DNS nur für Unbound.
  Der Benutzer `tor` darf TCP nach außen zu beliebigen Ports (Tor-Relays), sonst nichts.
- **Backup:** die ganze VM einmal am Tag in den vorhandenen Backup-Server, dort clientseitig verschlüsselt,
  7 Tage aufbewahrt. Der Schlüssel liegt auf dem Host, der die VM ohnehin sieht; der Backup-Server sieht nur
  verschlüsselte Blöcke. Ab v2 enthält die Kopie auch Host-, Onion- und Ansehen-Schlüssel, deshalb bleibt die
  kurze Aufbewahrung Pflicht. Die Snapshots sind absturzsicher, nicht anwendungskonsistent: Das Journal aus
  Abschnitt 5 macht einen halb geschriebenen Stand beim Start wieder ganz. Folge für `off`: Ein gelöschter
  Alias steht etwa eine Woche in alten Backups. Das steht auf der Website.
- Updates: Zincati wie heute, mailcover per `scp`, Container-Images versioniert.

## 13. Vertrauen

Niemand kann von außen sehen, was auf einem Server läuft. Ganz beweisen lässt sich das nur mit Remote
Attestation in einer vertraulichen VM, die der Hetzner-Server nicht kann. Der Plan macht deshalb alles andere
überprüfbar und begrenzt, was wir selbst wissen können.

### 13.1 Offener, reproduzierbarer Code

- **Repo öffentlich** unter AGPL, spätestens zum Start. Vorher die ganze Git-Historie auf Geheimnisse prüfen
  (gitleaks und von Hand).
- **Reproduzierbarer Build:** feste Go-Version (`toolchain` in go.mod), Module über go.sum festgelegt,
  `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags="-s -w -buildid="`. Ein Skript `deploy/release.sh`
  baut und gibt den SHA-256 aus. Jeder kann es nachbauen und muss denselben Hash bekommen.
- **Zwei unabhängige Builds pro Version:** GitHub Actions und lokal auf dem Mac. Nur wenn beide Hashes
  gleich sind, gibt es ein Release. Ein manipulierter Build-Rechner fällt so auf.
- **Öffentliches Log:** GitHub Actions signiert das Release ohne eigenen Schlüssel über Sigstore (Zertifikat
  mit Workflow und Commit) und trägt es in das öffentliche Log Rekor ein. Dort steht für immer, welcher Hash
  aus welchem Commit gebaut wurde.
- **Ausrollen nur mit Logeintrag:** Das Installationsskript auf der VM prüft vor dem Einspielen mit
  `cosign verify-blob` Signatur, Workflow, Commit und Rekor-Eintrag. Ohne gültigen Eintrag wird nichts
  installiert, auch nicht vom Admin.
- **`ssh ssh.mailcover.de version`** zeigt Commit und SHA-256 des laufenden Programms. Das ist eine Angabe
  des Servers selbst, kein Beweis. Zusammen mit dem Log fällt aber jede Abweichung auf, die wir zugeben
  müssten.
- Die Actions-Workflows sind festgelegt (Actions über Commit-Hash eingebunden, minimale Rechte,
  `id-token: write` nur für das Signieren).

### 13.2 Weniger wissen

- **Tor:** ein Onion-Dienst (v3) für SSH. Tor läuft als rootless Container und leitet auf einen eigenen
  Port von mailcover (127.0.0.1). Über Tor sehen wir keine IP-Adresse. Weil dort alle Verbindungen von
  127.0.0.1 kommen, gelten für diesen Port eigene Grenzen pro Schlüssel und gesamt, dazu Tors
  Proof-of-Work-Schutz gegen Überlastung (`HiddenServicePoWDefensesEnabled`). Der Onion-Schlüssel liegt nur
  auf der VM.
- **Selbst betreiben:** Die Website verweist deutlich darauf. Die Anleitung im Repo bleibt aktuell.

### 13.3 Was wir offen sagen

Auf der Website steht ausdrücklich: Um eine Mail weiterzuleiten, muss der Server ihr Ziel lesen. Das gilt für
jeden Weiterleitungsdienst. Die Mail liegt nur im Arbeitsspeicher, während sie weitergeleitet wird,
meistens wenige Sekunden, und wird nie auf die Platte geschrieben. Dazu: Wer einen Alias kennt und unsere
Datei bekommt, liest das Ziel dieses einen Alias. Ein übernommener Server sieht ab dann, was er weiterleitet.
Gelöschte Aliasse stehen bis zu 7 Tage in verschlüsselten Backups.

### 13.4 Später

- Externer Audit mit veröffentlichtem Bericht
- Transparenzbericht und Warrant Canary
- Remote Attestation, sobald sie bezahlbar ist

## 14. Bauabschnitte

1. **Vorab-Tests (je ein Tag):**
   - Mini-SSH-Server in Go gegen iPhone-Kurzbefehle: Schlüsseltausch, Host-Schlüssel, Verhalten bei Exit 1
   - echte DKIM-Header von Gmail, iCloud, Outlook, GMX, web.de, Proton und Yahoo sammeln und die Regeln aus
     Abschnitt 8 dagegen prüfen
2. **VM vergrößern** auf 3 GB RAM und 2 vCPU.
3. **Speicher MCOVER03:** eine Datei, drei Bereiche, Migration aus v1, Admin-Befehle, Admin-Gutscheine.
4. **SSH-Server** auf Port 22, OpenSSH auf 2222. Bestehende Nutzer (etwa iPhone-Kurzbefehle) werden per `mc account` als Konten
   angelegt, ihre bisherigen Befehle `new` und `off` funktionieren weiter. mcuser entfällt erst danach.
5. **DKIM-Prüfung**, `verify`, `forget`, `stop-…@`, Unbound.
6. **Rechtliches klären**, bevor Geld angenommen wird: Gewerbe, Steuern, TKG, Impressum, Bedingungen.
7. **Monero:** zwei Wallets an zwei Nodes, `buy` und `redeem`, alles erst im Stagenet.
8. **Vertrauen:** reproduzierbarer Build, zwei Builds, Sigstore und Rekor, geprüftes Ausrollen,
   `version`, Tor-Onion-Dienst.
9. **Website und Kurzbefehle.** Pull (Abschnitt 17) ist gebaut, kommt mit derselben Freigabe.
10. **Historie prüfen, Repo öffentlich,** Fuzzing.
11. **Unabhängige Prüfung als Tor zum Start:** mindestens ein Prüfer, der den Plan nicht geschrieben hat,
    liest den ganzen v2-Code (SSH-Server, Speicher, DKIM, Zahlung) und versucht, ihn zu brechen. Start erst,
    wenn alle Befunde behoben oder begründet abgelehnt und im Repo dokumentiert sind.

Jeder Abschnitt: Tests, `go vet`, staticcheck, govulncheck, Race-Detector.

## 15. Offen

- Ob iPhone-Kurzbefehle mit Exit-Status 1 die Ausgabe noch zeigen
- Ob Cake Wallet auf dem iPhone `monero:`-Links öffnet

## 16. Was die Prüfung geändert hat

| Befund | Änderung |
|---|---|
| Abwesenheitsnotizen und Helpdesks hätten fremde Adressen bestätigt (kritisch) | Betreff-Code muss exakt stimmen, automatische Mails abgelehnt |
| Alte signierte Mail plus angehängter `To` hätte gereicht (kritisch) | genau ein Header je Art, nur ausgerichtete Signatur zählt, `l=` verboten |
| Microsoft signiert `To` nicht, Outlook-Nutzer wären ausgesperrt (blockierend) | Prüfung über Betreff statt `To` |
| Fremder Monero-Node kann Zahlungen vortäuschen (blockierend) | zwei unabhängige Nodes müssen übereinstimmen (eigener Node verworfen: zu groß) |
| Bauabfolge hätte bestehende iPhones lahmgelegt (blockierend) | Konten per Admin anlegen, alte Befehle bleiben |
| Konto-Marke im Alias verband Aliasse eines Kontos | Marke gestrichen, `off` über bestätigte Adresse |
| Alte Dateiversionen auf der Platte zeigen, was sich zusammen geändert hat | Plätze an Ort und Stelle schreiben |
| Belegung und Umsatz für Plattendiebe lesbar | bewusst akzeptiert, Vollverschlüsselung verworfen (zu umständlich) |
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
| Ab 54 Gutscheinen im Monat wäre Einlösen am Journal gescheitert (3. Runde) | höchstens 16 Plätze je Vorgang freigeben, Migration in Schritten |
| Zwei Gutscheine mit gleicher Zahl-ID hätten eine Zahlung doppelt gezählt (3. Runde) | auch die Zahl-ID wird als verbraucht vermerkt |
| Paket ohne Preis ließ sich ohne Zahlung einlösen (3. Runde) | Preis 0 heißt: nicht im Verkauf |
| Admin-Gutscheine hatten vier Schreibweisen (3. Runde) | nur die kanonische Base32-Form, höchstens 90 Tage |
| Gesperrtes Gerät behielt den Pull-Schlüssel (3. Runde) | `revoke` nimmt ihn weg, Post wartet beim Absender bis `pullkey` |
| `pull` lud ein Postfach ganz in den Speicher (3. Runde) | eine Mail nach der anderen, je Postfach ein Abruf, 4 gesamt |
| DKIM-Falten quadratisch, Journal eines anderen Prozesses nicht eingespielt (3. Runde) | linear, Journal vor jedem Vorgang prüfen |
| Groß- und Kleinschreibung umging Grenzen, stop-Mail für fremden Alias wiederverwendbar (3. Runde) | Adresse kanonisch, Alias im stop-Betreff |
| MX und MTA-STS konnten auf interne Adressen zeigen (3. Runde) | nur öffentliche Adressen, Policy streng nach RFC 8461 |
| `sync` löschte vor fsync, Schleife ohne Fortschritt (3. Runde) | erst fsync, dann ack; Schluss ohne Fortschritt |
| Dienste liefen auch ohne Firewall (3. Runde) | `Requires=nftables.service` |
| Pull konnte über 512 MiB kommen (4. Runde) | Speicher für Pull doppelt gezählt, Budget 160 MiB, 2 Abrufe gleichzeitig |
| revoke und pullkey gleichzeitig: alter Schlüssel konnte bleiben (4. Runde) | Postfach immer aus frischem Konto, unter Sperre; Gerät im Vorgang geprüft |
| 250 vor fsync des Ordners, sync-Client mit festem Zwischennamen (4. Runde) | Fehler beim Ordner-fsync heißt 4xx, eindeutige Namen, neue Ordner gesynct |
| Sweep konnte ein Postfach dauerhaft sperren (4. Runde) | Zustände bleiben, nur neu gezählt, reservierte Mails zählen mit |
| Fehler beim Neuladen ließ RAM mit verworfenen Änderungen (4. Runde) | Datei gilt dann als veraltet, nächster Vorgang lädt zuerst; halbe Journale werden gelöscht |
| Adressfilter und MTA-STS zu lax (4. Runde) | alle IANA-Sonderbereiche, leeres `mx` und zu lange Policy abgelehnt |
| Updater: Tag-Name nur im Ref, Abbruch zwischen Tausch und Prüfung (4. Runde) | Name aus dem signierten Objekt, Sperre, `pending` mit Rückweg auch für Container |

## 17. Pull

Für alle, denen schon die Weiterleitung zu viel ist: kein Ziel, keine Adresse beim Anbieter, kein
Klartext auf der Platte. Der Server sieht die Mail nur im Speicher, während er sie verschlüsselt.

**Ablauf**

```
ssh ssh.mailcover.de buy pull          Gutschein p-…, 0.09 XMR (30 €), ein Jahr, 20 Aliasse
ssh ssh.mailcover.de redeem p-…        Konto entsteht, der Schlüssel dieser Sitzung wird Pull-Schlüssel
ssh ssh.mailcover.de new --pull        Pull-Alias, kostet einen Punkt
mailcover sync ~/Mail                  holen, lokal entschlüsseln, in den Maildir, auf dem Server löschen
```

Roh geht es auch ohne unser Programm: `ssh … pull` gibt ein tar mit `<id>.age`, entschlüsseln mit
`age -d -i ~/.ssh/mailcover`, löschen mit `ssh … ack <id> …`.

**Technik**

- Pull-Alias: derselbe Alias-Satz, Ziel `pull:<Postfach>`. Das Postfach ist eine zufällig wirkende ID, aus
  der Konto-ID abgeleitet. Mit bekanntem Alias und der Datei erfährt man nur sie, weder Schlüssel noch Konto.
- Verschlüsselung: age v1 mit `ssh-ed25519`-Empfänger (X25519 aus dem Ed25519-Schlüssel, ChaCha20-Poly1305,
  64-KiB-Blöcke). Eigene Umsetzung in `age.go`, nur `x/crypto`; gegen filippo.io/age in beide Richtungen
  geprüft. Die `X-Mailcover-Alias`-Kopfzeile ist mitverschlüsselt.
- Postfach: Ordner `HMAC(dk, Postfach)`, darin `until` (bezahlt bis), `key` (öffentlicher Pull-Schlüssel)
  und `<zufällige id>.age`. `until` und `key` folgen dem Konto bei jedem Einlösen und jedem Befehl. Geschrieben
  über Zwischendatei und rename, nie halb.
- **Gegen Vollspammen der Pull-Platte** (alle Ablehnungen vorübergehend, 4xx, der Absender versucht später):
  - Je Postfach höchstens 200 MB.
  - Jedes bezahlte Postfach hat 30 MB garantiert, genug für eine Mail in voller Größe (25 MB). Darüber wächst
    es nur aus dem gemeinsamen Rest, und nur solange allen anderen bezahlten Postfächern ihre 30 MB frei
    bleiben. Wer viele Postfächer flutet, füllt höchstens den Rest, kein anderes fällt unter seinen Boden.
  - Kapazität: Plattengröße minus 2 GB, die immer frei bleiben. Bei 20 GB also rund 18 GB.
  - Verkauft wird Pull nur, solange alle garantierten Böden zusammen höchstens die halbe Kapazität belegen
    (bei 20 GB rund 300 Postfächer). Die andere Hälfte ist der gemeinsame Puffer. Mehr Kunden: Platte vergrößern.
  - Je Absender-IP (IPv6 je /64) höchstens 100 MB Pull-Mail pro Stunde, je Postfach wie bei Weiterleitungen
    höchstens 300 Mails pro Stunde und je Alias 50.
  - Der Stand wird im Speicher mitgezählt und beim Start und alle 10 Minuten von der Platte neu gelesen.
- Abgelaufen oder nie bezahlt: 550 wie unbekannt. Nach 72 h löscht der Server jede Mail, abgeholt oder nicht.
  Postfächer 30 Tage nach Ablauf ganz.
- Pull-Platte: eigene virtuelle Platte (scsi1, `backup=0`), sonst läge Chiffretext 7 Tage im PBS-Backup.
- Konto-Satz: `PullUntil` (Tag), `PullKey` (32 B) und das Etikett des Geräts, dem er gehört, im bisher
  freien Rest, alte Sätze lesen sich weiter. Danach 1 Byte: welche Etiketten den Platz ihres Schlüssel-Satzes
  tragen (Abschnitt 10).
- Jedes Gerät des Kontos kann abholen und löschen, entschlüsseln nur der Pull-Schlüssel. Wer auf mehreren
  Rechnern lesen will, kopiert diesen Schlüssel. `pullkey` macht das aktuelle Gerät zum Pull-Schlüssel
  (gilt für neue Post). `revoke` des Geräts mit dem Pull-Schlüssel nimmt ihn weg: Neue Post bekommt dann
  450 und wartet beim Absender, bis ein Gerät `pullkey` ausführt.
- `pull` liefert alles Wartende als tar, eine Mail nach der anderen von der Platte. Je Postfach läuft ein
  Abruf, insgesamt zwei (Speicher). Wer eine Minute lang nichts abnimmt, verliert die Verbindung und damit
  seinen Platz; nach 10 Minuten endet jeder Abruf. `mailcover sync` bestätigt erst nach fsync von Datei und Ordner.
- Pull braucht einen Ed25519-Schlüssel. RSA und ECDSA bekommen beim Einlösen eine klare Meldung, bevor die
  Zahlung geprüft wird, der Gutschein bleibt gültig.

**Was bleibt sichtbar:** Zahl der Pull-Postfächer, ihre Laufzeit, Zahl und Größe der wartenden Mails und
ihre Ankunftszeit, und dass ein Konto zu einer bestimmten Zeit abholt. Wer die Platte hat, sieht im Ordner
den öffentlichen Pull-Schlüssel; mit dem öffentlichen SSH-Schlüssel eines Verdächtigen kann er so prüfen,
ob dessen Postfach dabei ist. Inhalt, Absender und Betreff nicht.

**Später:** IMAP-Server im Client (`mailcover sync --imap`), damit Mail-Programme direkt lesen. Bis dahin:
Maildir, das mutt, aerc, neomutt und Dovecot lokal lesen.

