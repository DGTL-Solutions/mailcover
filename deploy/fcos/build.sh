#!/usr/bin/env bash
# Builds mailcover for Linux and from it the Ignition file for Fedora CoreOS.
#
#   DOMAIN=mailcover.de IP=203.0.113.10/26 GW=203.0.113.1 MAC=00:50:56:xx:xx:xx \
#   SSH_KEY=~/.ssh/id_ed25519.pub SSH_FROM=198.51.100.7 ADMIN=admin@example.org \
#   NODE1=node1.example:18089:<ip> NODE2=… [XMR_NET=stagenet] \
#   RELEASE_FPR=<owner's GPG fingerprint, 40 hex> \
#   ./deploy/fcos/build.sh [outdir]
#
# NODEn: Monero node for wallet n as name:port:IP. The node needs TLS with a valid certificate for the
# name (for example Let's Encrypt). The IP is in the firewall; "mailcover nodeproxy" connects only there
# and checks the certificate and hostname, the wallet talks only to the proxy.
#
# RELEASE_FPR: the VM installs only tags signed by this key. The public key is exported from the
# local gpg and goes into the Ignition, not into the repo.
#
# Result in the output directory (default: deploy/fcos/out): mailcover.bu (filled in) and mailcover.ign.
# No binary is included: on first boot the VM fetches the newest release itself (mc-update).
# Needs gpg and butane (https://github.com/coreos/butane/releases).
set -euo pipefail
: "${DOMAIN:?}" "${IP:?e.g. 203.0.113.10/26}" "${GW:?}" "${MAC:?}" "${SSH_KEY:?path to the public key}" "${SSH_FROM:?IP that SSH comes from}"
: "${ADMIN:?destination for abuse@ and postmaster@}" "${NODE1:?name:port:ip}" "${NODE2:?name:port:ip}"
: "${RELEASE_FPR:?GPG fingerprint that signs release tags}"
RELEASE_FPR=$(tr -d ' ' <<<"$RELEASE_FPR" | tr a-f A-F)
[[ $RELEASE_FPR =~ ^[0-9A-F]{40}$ ]] || { echo "RELEASE_FPR: 40 hex characters" >&2; exit 1; }
IFS=: read -r N1H N1P N1I N1X <<<"$NODE1"
IFS=: read -r N2H N2P N2I N2X <<<"$NODE2"
[ -z "$N1X$N2X" ] || { echo "NODEn: name:port:ip, without fingerprint (the proxy checks certificate and hostname)" >&2; exit 1; }
for i in "$N1I" "$N2I"; do
  [[ $i =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "NODE IP: IPv4 expected" >&2; exit 1; }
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
[ -s "$FILES/release-key.asc" ] || { echo "key $RELEASE_FPR not in the local gpg" >&2; exit 1; }

key="$(cat "$SSH_KEY")"
sed -e "s|@DOMAIN@|$DOMAIN|g" -e "s|@MXHOST@|$MXHOST|g" -e "s|@IP@|$IP|g" -e "s|@GW@|$GW|g" \
    -e "s|@MAC@|$MAC|g" -e "s|@SSH_FROM@|$SSH_FROM|g" -e "s|@SSH_KEY@|$key|g" -e "s|@ADMIN@|$ADMIN|g" \
    -e "s|@NODE1_HOST@|$N1H|g" -e "s|@NODE1_PORT@|$N1P|g" -e "s|@NODE1_IP@|$N1I|g" \
    -e "s|@NODE2_HOST@|$N2H|g" -e "s|@NODE2_PORT@|$N2P|g" -e "s|@NODE2_IP@|$N2I|g" \
    -e "s|@XMR_NETFLAG@|$NETFLAG|g" -e "s|@RELEASE_FPR@|$RELEASE_FPR|g" \
    "$HERE/mailcover.bu.in" > "$OUT/mailcover.bu"
! grep -n '@[A-Z_]*@' "$OUT/mailcover.bu" || { echo "placeholders left over"; exit 1; }
"$BUTANE" --strict --files-dir "$FILES" -o "$OUT/mailcover.ign" "$OUT/mailcover.bu"
echo "$OUT/mailcover.ign ($(du -h "$OUT/mailcover.ign" | cut -f1))"
