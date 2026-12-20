#!/usr/bin/env bash
# Baut mailcover für Linux und daraus die Ignition-Datei für Fedora CoreOS.
#
#   DOMAIN=mailcover.de IP=203.0.113.10/26 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
#   SSH_KEY=~/.ssh/id_ed25519.pub SSH_FROM=198.51.100.7 ADMIN=admin@example.org \
#   NODE1=node1.example:18089:<ip> NODE2=… [XMR_NET=stagenet] \
#   RELEASE_FPR=<GPG-Fingerprint des Owners, 40 Hex> \
#   ./deploy/fcos/build.sh [ausgabeordner]
#
# NODEn: Monero-Node für Wallet n als Name:Port:IP. Der Node braucht TLS mit gültigem Zertifikat für den
# Namen (etwa Let's Encrypt). Die IP steht in der Firewall; "mailcover nodeproxy" verbindet nur dorthin
# und prüft Zertifikat und Hostnamen, die Wallet spricht nur mit dem Proxy.
#
# RELEASE_FPR: Nur Tags, die dieser Schlüssel signiert hat, spielt die VM ein. Der öffentliche Schlüssel
# wird aus dem lokalen gpg exportiert und kommt in die Ignition. Die VM nimmt nicht die Kopie für Nutzer
# in deploy/release-key.asc, sonst könnte jeder mit Schreibrecht am Repo den Schlüssel tauschen.
#
# Ergebnis im Ausgabeordner (Standard: deploy/fcos/out): mailcover.bu (ausgefüllt) und mailcover.ign.
# Ein Programm kommt nicht mit: Die VM holt sich beim ersten Start das neueste Release (mc-update).
# Braucht gpg und butane (https://github.com/coreos/butane/releases).
set -euo pipefail
: "${DOMAIN:?}" "${IP:?z. B. 203.0.113.10/26}" "${GW:?}" "${MAC:?}" "${SSH_KEY:?Pfad zum öffentlichen Schlüssel}" "${SSH_FROM:?IP, von der SSH kommt}"
: "${ADMIN:?Ziel für abuse@ und postmaster@}" "${NODE1:?name:port:ip}" "${NODE2:?name:port:ip}"
: "${RELEASE_FPR:?GPG-Fingerprint, der Release-Tags signiert}"
RELEASE_FPR=$(tr -d ' ' <<<"$RELEASE_FPR" | tr a-f A-F)
[[ $RELEASE_FPR =~ ^[0-9A-F]{40}$ ]] || { echo "RELEASE_FPR: 40 Hex-Zeichen" >&2; exit 1; }
IFS=: read -r N1H N1P N1I N1X <<<"$NODE1"
IFS=: read -r N2H N2P N2I N2X <<<"$NODE2"
[ -z "$N1X$N2X" ] || { echo "NODEn: name:port:ip, ohne Fingerprint (der Proxy prüft Zertifikat und Hostnamen)" >&2; exit 1; }
for i in "$N1I" "$N2I"; do
  [[ $i =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "NODE-IP: IPv4 erwartet" >&2; exit 1; }
done
NETFLAG=""
[ "${XMR_NET:-mainnet}" = stagenet ] && NETFLAG="--stagenet"
MXHOST="${MXHOST:-mx.$DOMAIN}"
BUTANE="${BUTANE:-butane}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out}"
FILES="$OUT/files"
rm -rf "$FILES" && mkdir -p "$FILES"
cp -r "$HERE/containers" "$HERE/mc-update" "$FILES/"
gpg --export --export-options export-minimal --armor "$RELEASE_FPR" >"$FILES/release-key.asc"
[ -s "$FILES/release-key.asc" ] || { echo "Schlüssel $RELEASE_FPR nicht im lokalen gpg" >&2; exit 1; }

key="$(cat "$SSH_KEY")"
sed -e "s|@DOMAIN@|$DOMAIN|g" -e "s|@MXHOST@|$MXHOST|g" -e "s|@IP@|$IP|g" -e "s|@GW@|$GW|g" \
    -e "s|@MAC@|$MAC|g" -e "s|@SSH_FROM@|$SSH_FROM|g" -e "s|@SSH_KEY@|$key|g" -e "s|@ADMIN@|$ADMIN|g" \
    -e "s|@NODE1_HOST@|$N1H|g" -e "s|@NODE1_PORT@|$N1P|g" -e "s|@NODE1_IP@|$N1I|g" \
    -e "s|@NODE2_HOST@|$N2H|g" -e "s|@NODE2_PORT@|$N2P|g" -e "s|@NODE2_IP@|$N2I|g" \
    -e "s|@XMR_NETFLAG@|$NETFLAG|g" -e "s|@RELEASE_FPR@|$RELEASE_FPR|g" \
    "$HERE/mailcover.bu.in" > "$OUT/mailcover.bu"
! grep -n '@[A-Z_]*@' "$OUT/mailcover.bu" || { echo "Platzhalter übrig"; exit 1; }
"$BUTANE" --strict --files-dir "$FILES" -o "$OUT/mailcover.ign" "$OUT/mailcover.bu"
echo "$OUT/mailcover.ign ($(du -h "$OUT/mailcover.ign" | cut -f1))"
