#!/usr/bin/env bash
# Tests für die Tag-Auswahl von deploy/fcos/mc-update, ohne Netz, root oder podman: das echte Skript läuft
# gegen Fakes in fakes/ (podman, git, curl, gpg, systemctl, flock), alle Pfade in einem Temp-Verzeichnis.
# Nicht abgedeckt: echtes GPG, git, podman, cosign und systemd auf FCOS.
#
#   deploy/fcos/test/mc-update-test.sh [pfad/zu/mc-update]
# Die Prüfausdrücke stehen in einfachen Anführungszeichen und laufen erst in ok() per eval.
# shellcheck disable=SC2016,SC2034
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
SRC=${1:-$here/../mc-update}
export PATH="$here/fakes:$PATH" FPR_EXPECT=ABCDEF0123
pass=0 fail=0 dirs=()
trap 'rm -rf "${dirs[@]}"' EXIT
A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa B=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
C=cccccccccccccccccccccccccccccccccccccccc D=dddddddddddddddddddddddddddddddddddddddd

# Frische VM mit installiertem Tag $1
setup() {
  R=$(mktemp -d); dirs+=("$R"); export FIX=$R/fix CALLS=$R/calls; : >"$CALLS"; : >"$R/log"
  mkdir -p "$R/etc/mailcover/containers" "$R/st" "$R/bin"; echo x >"$R/etc/mailcover/containers/x"
  echo "$FPR_EXPECT" >"$R/etc/mailcover/release-fpr"; : >"$R/etc/mailcover/release-key.asc"
  echo "$1" >"$R/st/installed"; echo old >"$R/bin/mailcover"; chmod +x "$R/bin/mailcover"
  sed -e "s#/etc/mailcover#$R/etc/mailcover#g" -e "s#^ST=.*#ST=$R/st#" -e "s#^BIN=.*#BIN=$R/bin/mailcover#" \
    -e "s#/var/lib/mailcover/mailcover.bin#$R/nicht-da#" "$SRC" >"$R/mc-update"
  chmod +x "$R/mc-update"
}
fix() { printf '%s\n' "$@" >"$FIX"; }
mcu() { rc=0; "$R/mc-update" "$@" </dev/null 2>>"$R/log" || rc=$?; }
inst() { cat "$R/st/installed"; }
ok() {
  if eval "$2"; then pass=$((pass+1)); echo "ok   $1"
  else fail=$((fail+1)); echo "FAIL $1"; sed 's/^/     /' "$R/log"; fi
}

# Angriff: unsignierter höchster Tag mit Release-Dateien hält keine Updates auf und wird gemerkt
setup v1.0.0; fix "v999.0.0 $A assets sigstore" "v1.1.0 $B signed assets sigstore"
mcu; ok "unsignierter v999 mit Dateien: v1.1.0 wird installiert" '[ "$(inst)" = v1.1.0 ]'
ok "v999 steht in unsigned" 'grep -qx "v999.0.0 $A" "$R/st/unsigned" 2>/dev/null'
: >"$CALLS"; mcu
ok "zweiter Lauf holt v999 nicht erneut" '! grep -q "FETCH v999" "$CALLS" && [ $rc = 0 ]'

# Angriff ohne Release-Dateien
setup v1.0.0; fix "v999.0.0 $A" "v1.1.0 $B signed assets sigstore"
mcu; ok "v999 ohne Dateien: v1.1.0 wird installiert" '[ "$(inst)" = v1.1.0 ]'

# Legitimer neuer Tag, die Dateien kommen ein paar Minuten später: nicht dauerhaft übersprungen
setup v1.0.0; fix "v1.1.0 $B signed sigstore"
mcu; ok "neuer Tag ohne Dateien: wartet, exit 0" '[ "$(inst)" = v1.0.0 ] && [ $rc = 0 ] && ! grep -q v1.1.0 "$R/st/unsigned" "$R/st/bad" 2>/dev/null'
fix "v1.1.0 $B signed assets sigstore"; mcu
ok "Dateien da: v1.1.0 wird installiert" '[ "$(inst)" = v1.1.0 ]'

# Normalfall
setup v1.0.0; fix "v1.1.0 $B signed assets sigstore" "v1.2.0 $C signed assets sigstore"
mcu; ok "höchster gültiger Tag v1.2.0" '[ "$(inst)" = v1.2.0 ] && [ "$(cat "$R/st/previous")" = v1.0.0 ]'
mcu; ok "schon installiert: exit 0" '[ $rc = 0 ] && [ "$(inst)" = v1.2.0 ]'

# Derselbe Tag-Name neu gepusht, jetzt signiert (anderes Objekt): wird neu geprüft
setup v1.0.0; fix "v1.1.0 $A assets sigstore"
mcu; ok "unsigniert: bleibt, exit 1" '[ "$(inst)" = v1.0.0 ] && [ $rc = 1 ]'
fix "v1.1.0 $B signed assets sigstore"; mcu
ok "neu signiertes Objekt gleichen Namens wird installiert" '[ "$(inst)" = v1.1.0 ]'

# Holen schlägt fehl: nicht gemerkt, ältere gehen
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore fetchfail" "v1.1.0 $B signed assets sigstore"
mcu; ok "Holen fehlgeschlagen: v1.1.0 installiert, v1.2.0 nicht gemerkt" '[ "$(inst)" = v1.1.0 ] && ! grep -q v1.2.0 "$R/st/unsigned" "$R/st/bad"'
fix "v1.2.0 $C signed assets sigstore" "v1.1.0 $B signed assets sigstore"; mcu
ok "nächster Lauf: v1.2.0" '[ "$(inst)" = v1.2.0 ]'

# Sigstore schlägt fehl: nicht gemerkt, ältere gehen
setup v1.0.0; fix "v1.2.0 $C signed assets" "v1.1.0 $B signed assets sigstore"
mcu; ok "Sigstore v1.2.0 kaputt: v1.1.0 installiert" '[ "$(inst)" = v1.1.0 ] && ! grep -q v1.2.0 "$R/st/unsigned" "$R/st/bad"'

# Eigener Build passt nicht zum Release: gesperrt wie bisher, ältere gehen
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore badhash" "v1.1.0 $B signed assets sigstore"
mcu; ok "Hash falsch: v1.2.0 in bad, v1.1.0 installiert" '[ "$(inst)" = v1.1.0 ] && grep -qx v1.2.0 "$R/st/bad"'

# Gesperrter höchster Tag hält ältere nicht auf
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore" "v1.1.0 $B signed assets sigstore"; echo v1.2.0 >"$R/st/bad"
mcu; ok "v1.2.0 gesperrt: v1.1.0 installiert" '[ "$(inst)" = v1.1.0 ]'

# Nichts Neueres (und ein ungültiger Tag-Name auf GitHub)
setup v1.2.0; fix "v1.1.0 $B signed assets sigstore" "v999.0.0x $D signed assets sigstore"
mcu; ok "nichts Neueres: exit 0, nichts geholt" '[ $rc = 0 ] && [ "$(inst)" = v1.2.0 ] && ! grep -q FETCH "$CALLS"'

# Handaufruf: genau dieser Tag, die Liste unsigned zählt nicht, --force wie bisher
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore" "v1.1.0 $B signed assets sigstore"; echo "v1.1.0 $B" >"$R/st/unsigned"
mcu v1.1.0; ok "mc-update v1.1.0 installiert genau v1.1.0" '[ "$(inst)" = v1.1.0 ]'
mcu v1.0.0; ok "älterer Tag ohne --force: nichts" '[ $rc = 0 ] && [ "$(inst)" = v1.1.0 ]'
mcu v1.0.0x; ok "ungültiger Tag: exit 1" '[ $rc = 1 ]'
setup v1.2.0; fix "v1.1.0 $B signed assets sigstore"; echo v1.1.0 >"$R/st/bad"
mcu v1.1.0 --force; ok "--force: gesperrter älterer Tag wird installiert" '[ "$(inst)" = v1.1.0 ]'
setup v1.0.0; fix "v1.1.0 $A assets sigstore"
mcu v1.1.0; ok "Handaufruf unsignierter Tag: exit 1, bleibt" '[ $rc = 1 ] && [ "$(inst)" = v1.0.0 ]'

# --status
setup v1.0.0; echo "v9.0.0 $A" >"$R/st/unsigned"
out=$("$R/mc-update" --status 2>&1)
ok "--status zeigt unsignierte Tags" 'grep -q "unsigniert:.*v9.0.0" <<<"$out"'

echo "pass=$pass fail=$fail"
[ $fail = 0 ]
