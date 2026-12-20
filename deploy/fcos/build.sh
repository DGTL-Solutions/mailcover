#!/usr/bin/env bash
# Baut mailcover für Linux und daraus die Ignition-Datei für Fedora CoreOS.
#
#   DOMAIN=mailcover.de IP=203.0.113.10/26 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
#   SSH_KEY=~/.ssh/id_ed25519.pub SSH_FROM=198.51.100.7 ADMIN=admin@example.org \
#   NODE1=node1.example:18089:<ip>:<sha256-fingerprint-hex-ohne-doppelpunkte> NODE2=… [XMR_NET=stagenet] \
#   ./deploy/fcos/build.sh [ausgabeordner]
#
# NODEn: Monero-Node für Wallet n als Name:Port:IP:TLS-Fingerprint. Die IP steht in der Firewall,
# der Fingerprint wird von der Wallet geprüft.
#
# Ergebnis im Ausgabeordner (Standard: deploy/fcos/out): mailcover (Programm), mailcover.bu (ausgefüllt),
# mailcover.ign. Das Programm kommt nach dem Erstboot per scp in die VM (siehe README).
# Braucht go und butane (https://github.com/coreos/butane/releases).
set -euo pipefail
: "${DOMAIN:?}" "${IP:?z. B. 203.0.113.10/26}" "${GW:?}" "${MAC:?}" "${SSH_KEY:?Pfad zum öffentlichen Schlüssel}" "${SSH_FROM:?IP, von der SSH kommt}"
: "${ADMIN:?Ziel für abuse@ und postmaster@}" "${NODE1:?name:port:ip:fingerprint}" "${NODE2:?name:port:ip:fingerprint}"
IFS=: read -r N1H N1P N1I N1F <<<"$NODE1"
IFS=: read -r N2H N2P N2I N2F <<<"$NODE2"
NETFLAG=""
[ "${XMR_NET:-mainnet}" = stagenet ] && NETFLAG="--stagenet"
MXHOST="${MXHOST:-mx.$DOMAIN}"
BUTANE="${BUTANE:-butane}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out}"
mkdir -p "$OUT"

(cd "$HERE/../.." && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -buildvcs=false -ldflags="-s -w -buildid= -X main.commit=$(git rev-parse HEAD)" -o "$OUT/mailcover" .)

key="$(cat "$SSH_KEY")"
sed -e "s|@DOMAIN@|$DOMAIN|g" -e "s|@MXHOST@|$MXHOST|g" -e "s|@IP@|$IP|g" -e "s|@GW@|$GW|g" \
    -e "s|@MAC@|$MAC|g" -e "s|@SSH_FROM@|$SSH_FROM|g" -e "s|@SSH_KEY@|$key|g" -e "s|@ADMIN@|$ADMIN|g" \
    -e "s|@NODE1_HOST@|$N1H|g" -e "s|@NODE1_PORT@|$N1P|g" -e "s|@NODE1_IP@|$N1I|g" -e "s|@NODE1_FP@|$N1F|g" \
    -e "s|@NODE2_HOST@|$N2H|g" -e "s|@NODE2_PORT@|$N2P|g" -e "s|@NODE2_IP@|$N2I|g" -e "s|@NODE2_FP@|$N2F|g" \
    -e "s|@XMR_NETFLAG@|$NETFLAG|g" \
    "$HERE/mailcover.bu.in" > "$OUT/mailcover.bu"
! grep -n '@[A-Z_]*@' "$OUT/mailcover.bu" || { echo "Platzhalter übrig"; exit 1; }
"$BUTANE" --strict --files-dir "$HERE" -o "$OUT/mailcover.ign" "$OUT/mailcover.bu"
echo "$OUT/mailcover.ign ($(du -h "$OUT/mailcover.ign" | cut -f1))"
