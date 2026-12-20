#!/usr/bin/env bash
# Tests for the tag selection of deploy/fcos/mc-update, without network, root or podman: the real script runs
# against fakes in fakes/ (podman, git, curl, gpg, systemctl, flock), all paths in a temp directory.
# Not covered: real GPG, git, podman, cosign and systemd on FCOS.
#
#   deploy/fcos/test/mc-update-test.sh [path/to/mc-update]
# The check expressions are in single quotes and only run in ok() via eval.
# shellcheck disable=SC2016,SC2034
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
SRC=${1:-$here/../mc-update}
export PATH="$here/fakes:$PATH" FPR_EXPECT=ABCDEF0123
pass=0 fail=0 dirs=()
trap 'rm -rf "${dirs[@]}"' EXIT
A=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa B=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
C=cccccccccccccccccccccccccccccccccccccccc D=dddddddddddddddddddddddddddddddddddddddd

# Fresh VM with installed tag $1
setup() {
  R=$(mktemp -d); dirs+=("$R"); export FIX=$R/fix CALLS=$R/calls; : >"$CALLS"; : >"$R/log"
  mkdir -p "$R/etc/mailcover/containers" "$R/st" "$R/bin"; echo x >"$R/etc/mailcover/containers/x"
  echo "$FPR_EXPECT" >"$R/etc/mailcover/release-fpr"; : >"$R/etc/mailcover/release-key.asc"
  echo "$1" >"$R/st/installed"; echo old >"$R/bin/mailcover"; chmod +x "$R/bin/mailcover"
  sed -e "s#/etc/mailcover#$R/etc/mailcover#g" -e "s#^ST=.*#ST=$R/st#" -e "s#^BIN=.*#BIN=$R/bin/mailcover#" \
    -e "s#/var/lib/mailcover/mailcover.bin#$R/not-there#" "$SRC" >"$R/mc-update"
  chmod +x "$R/mc-update"
}
fix() { printf '%s\n' "$@" >"$FIX"; }
mcu() { rc=0; "$R/mc-update" "$@" </dev/null 2>>"$R/log" || rc=$?; }
inst() { cat "$R/st/installed"; }
ok() {
  if eval "$2"; then pass=$((pass+1)); echo "ok   $1"
  else fail=$((fail+1)); echo "FAIL $1"; sed 's/^/     /' "$R/log"; fi
}

# Attack: unsigned highest tag with release files does not hold up updates and is recorded
setup v1.0.0; fix "v999.0.0 $A assets sigstore" "v1.1.0 $B signed assets sigstore"
mcu; ok "unsigned v999 with files: v1.1.0 is installed" '[ "$(inst)" = v1.1.0 ]'
ok "v999 is in unsigned" 'grep -qx "v999.0.0 $A" "$R/st/unsigned" 2>/dev/null'
: >"$CALLS"; mcu
ok "second run does not fetch v999 again" '! grep -q "FETCH v999" "$CALLS" && [ $rc = 0 ]'

# Attack without release files
setup v1.0.0; fix "v999.0.0 $A" "v1.1.0 $B signed assets sigstore"
mcu; ok "v999 without files: v1.1.0 is installed" '[ "$(inst)" = v1.1.0 ]'

# Legitimate new tag, the files arrive a few minutes later: not skipped permanently
setup v1.0.0; fix "v1.1.0 $B signed sigstore"
mcu; ok "new tag without files: waits, exit 0" '[ "$(inst)" = v1.0.0 ] && [ $rc = 0 ] && ! grep -q v1.1.0 "$R/st/unsigned" "$R/st/bad" 2>/dev/null'
fix "v1.1.0 $B signed assets sigstore"; mcu
ok "files there: v1.1.0 is installed" '[ "$(inst)" = v1.1.0 ]'

# Normal case
setup v1.0.0; fix "v1.1.0 $B signed assets sigstore" "v1.2.0 $C signed assets sigstore"
mcu; ok "highest valid tag v1.2.0" '[ "$(inst)" = v1.2.0 ] && [ "$(cat "$R/st/previous")" = v1.0.0 ]'
mcu; ok "already installed: exit 0" '[ $rc = 0 ] && [ "$(inst)" = v1.2.0 ]'

# Same tag name pushed again, now signed (different object): is checked again
setup v1.0.0; fix "v1.1.0 $A assets sigstore"
mcu; ok "unsigned: stays, exit 1" '[ "$(inst)" = v1.0.0 ] && [ $rc = 1 ]'
fix "v1.1.0 $B signed assets sigstore"; mcu
ok "newly signed object with the same name is installed" '[ "$(inst)" = v1.1.0 ]'

# Fetch fails: not recorded, older ones go through
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore fetchfail" "v1.1.0 $B signed assets sigstore"
mcu; ok "fetch failed: v1.1.0 installed, v1.2.0 not recorded" '[ "$(inst)" = v1.1.0 ] && ! grep -q v1.2.0 "$R/st/unsigned" "$R/st/bad"'
fix "v1.2.0 $C signed assets sigstore" "v1.1.0 $B signed assets sigstore"; mcu
ok "next run: v1.2.0" '[ "$(inst)" = v1.2.0 ]'

# Sigstore fails: not recorded, older ones go through
setup v1.0.0; fix "v1.2.0 $C signed assets" "v1.1.0 $B signed assets sigstore"
mcu; ok "Sigstore v1.2.0 broken: v1.1.0 installed" '[ "$(inst)" = v1.1.0 ] && ! grep -q v1.2.0 "$R/st/unsigned" "$R/st/bad"'

# Own build does not match the release: blocked as before, older ones go through
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore badhash" "v1.1.0 $B signed assets sigstore"
mcu; ok "wrong hash: v1.2.0 in bad, v1.1.0 installed" '[ "$(inst)" = v1.1.0 ] && grep -qx v1.2.0 "$R/st/bad"'

# Blocked highest tag does not hold up older ones
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore" "v1.1.0 $B signed assets sigstore"; echo v1.2.0 >"$R/st/bad"
mcu; ok "v1.2.0 blocked: v1.1.0 installed" '[ "$(inst)" = v1.1.0 ]'

# Nothing newer (and an invalid tag name on GitHub)
setup v1.2.0; fix "v1.1.0 $B signed assets sigstore" "v999.0.0x $D signed assets sigstore"
mcu; ok "nothing newer: exit 0, nothing fetched" '[ $rc = 0 ] && [ "$(inst)" = v1.2.0 ] && ! grep -q FETCH "$CALLS"'

# Manual run: exactly this tag, the unsigned list does not count, --force as before
setup v1.0.0; fix "v1.2.0 $C signed assets sigstore" "v1.1.0 $B signed assets sigstore"; echo "v1.1.0 $B" >"$R/st/unsigned"
mcu v1.1.0; ok "mc-update v1.1.0 installs exactly v1.1.0" '[ "$(inst)" = v1.1.0 ]'
mcu v1.0.0; ok "older tag without --force: nothing" '[ $rc = 0 ] && [ "$(inst)" = v1.1.0 ]'
mcu v1.0.0x; ok "invalid tag: exit 1" '[ $rc = 1 ]'
setup v1.2.0; fix "v1.1.0 $B signed assets sigstore"; echo v1.1.0 >"$R/st/bad"
mcu v1.1.0 --force; ok "--force: blocked older tag is installed" '[ "$(inst)" = v1.1.0 ]'
setup v1.0.0; fix "v1.1.0 $A assets sigstore"
mcu v1.1.0; ok "manual run unsigned tag: exit 1, stays" '[ $rc = 1 ] && [ "$(inst)" = v1.0.0 ]'

# --status
setup v1.0.0; echo "v9.0.0 $A" >"$R/st/unsigned"
out=$("$R/mc-update" --status 2>&1)
ok "--status shows unsigned tags" 'grep -q "unsigned:.*v9.0.0" <<<"$out"'

echo "pass=$pass fail=$fail"
[ $fail = 0 ]
