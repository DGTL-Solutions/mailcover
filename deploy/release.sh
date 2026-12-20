#!/usr/bin/env bash
# Reproduzierbarer Build. Aus demselben Commit bekommt jeder dieselben Bytes, egal auf welchem Rechner.
#
#   deploy/release.sh [ausgabe]          alle Ziele aus dem ausgecheckten Commit, dazu SHA256SUMS
#   TARGETS=linux/amd64 deploy/release.sh /tmp/out    nur ein Ziel (so baut die VM nach)
#   deploy/release.sh --check v2.0.0     selbst bauen und mit dem GitHub-Release vergleichen
#
# Feste Go-Version (toolchain in go.mod), Module über go.sum, keine Pfade, keine Build-ID, kein cgo.
set -euo pipefail
cd "$(dirname "$0")/.."
GO_VERSION=$(awk '/^toolchain /{print $2}' go.mod)
export CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN="$GO_VERSION"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

if [ "${1:-}" = --check ]; then
  tag=${2:?Tag fehlt}
  [ "$(git rev-parse HEAD)" = "$(git rev-parse "$tag^{commit}")" ] || { echo "erst: git checkout $tag" >&2; exit 1; }
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  "$0" "$tmp/out" >/dev/null
  gh release download "$tag" -p SHA256SUMS -D "$tmp/rel"
  if diff <(sort "$tmp/out/SHA256SUMS") <(sort "$tmp/rel/SHA256SUMS"); then
    echo "$tag: lokaler Build gleich dem Release"
  else
    echo "$tag: ABWEICHUNG zwischen lokalem Build und Release" >&2; exit 1
  fi
  exit 0
fi

out=${1:-dist}
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "Arbeitskopie nicht sauber" >&2; exit 1; }
commit=$(git rev-parse HEAD)
tag=$(git describe --tags --exact-match 2>/dev/null || echo dev)
mkdir -p "$out"
for t in ${TARGETS:-linux/amd64 linux/arm64 darwin/arm64 darwin/amd64}; do
  GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid= -X main.commit=$commit -X main.release=$tag" \
    -o "$out/mailcover-${t%/*}-${t#*/}" .
done
(cd "$out" && sha mailcover-* > SHA256SUMS && cat SHA256SUMS)
