# Sicherheitslücken melden

Bitte keine öffentlichen Issues oder PRs für Sicherheitslücken.

Melde sie privat über GitHub: Reiter **Security**, dann **Report a vulnerability**
(https://github.com/DGTL-Solutions/mailcover/security/advisories/new).

Ablauf:

1. Wir bestätigen die Meldung und legen daraus ein Advisory im Entwurf an.
2. Der Fix entsteht in einem privaten Fork des Advisorys. Wer gemeldet hat, kann dort mitarbeiten.
3. Nach dem Merge folgt ein signiertes Release, das auf dem Server per `mc-update` eingespielt wird.
4. Danach wird das Advisory veröffentlicht, bei Bedarf mit CVE. Wer gemeldet hat, wird genannt, wenn gewünscht.

Unterstützt wird nur das jeweils neueste Release.
