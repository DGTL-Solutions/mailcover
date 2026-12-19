#!/usr/bin/env bash
# Baut mailcover für Linux und daraus die Ignition-Datei für Fedora CoreOS.
#
#   DOMAIN=mailcover.de IP=203.0.113.10/26 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
#   SSH_KEY=~/.ssh/id_ed25519.pub SSH_FROM=198.51.100.7 ./deploy/fcos/build.sh [ausgabeordner]
#
# Ergebnis im Ausgabeordner (Standard: deploy/fcos/out): mailcover (Programm), mailcover.bu (ausgefüllt),
# mailcover.ign. Das Programm kommt nach dem Erstboot per scp in die VM (siehe README).
# Braucht go und butane (https://github.com/coreos/butane/releases).
set -euo pipefail
: "${DOMAIN:?}" "${IP:?z. B. 203.0.113.10/26}" "${GW:?}" "${MAC:?}" "${SSH_KEY:?Pfad zum öffentlichen Schlüssel}" "${SSH_FROM:?IP, von der SSH kommt}"
MXHOST="${MXHOST:-mx.$DOMAIN}"
BUTANE="${BUTANE:-butane}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out}"
mkdir -p "$OUT"

(cd "$HERE/../.." && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$OUT/mailcover" .)

key="$(cat "$SSH_KEY")"
sed -e "s|@DOMAIN@|$DOMAIN|g" -e "s|@MXHOST@|$MXHOST|g" -e "s|@IP@|$IP|g" -e "s|@GW@|$GW|g" \
    -e "s|@MAC@|$MAC|g" -e "s|@SSH_FROM@|$SSH_FROM|g" -e "s|@SSH_KEY@|$key|g" \
    "$HERE/mailcover.bu.in" > "$OUT/mailcover.bu"
! grep -n '@[A-Z_]*@' "$OUT/mailcover.bu" || { echo "Platzhalter übrig"; exit 1; }
"$BUTANE" --strict -o "$OUT/mailcover.ign" "$OUT/mailcover.bu"
echo "$OUT/mailcover.ign ($(du -h "$OUT/mailcover.ign" | cut -f1))"
