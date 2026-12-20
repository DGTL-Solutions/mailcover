#!/usr/bin/env bash
# Reproducible build. From the same commit everyone gets the same bytes, no matter on which machine.
#
#   deploy/release.sh [outdir]           all targets from the checked-out commit, plus SHA256SUMS
#   TARGETS=linux/amd64 deploy/release.sh /tmp/out    only one target (this is how the VM rebuilds)
#   deploy/release.sh --check v2.0.0     build it yourself and compare with the GitHub release
#
# Fixed Go version (toolchain in go.mod), modules via go.sum, no paths, no build ID, no cgo.
set -euo pipefail
cd "$(dirname "$0")/.."
GO_VERSION=$(awk '/^toolchain /{print $2}' go.mod)
export CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN="$GO_VERSION"
sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

if [ "${1:-}" = --check ]; then
  tag=${2:?tag missing}
  [ "$(git rev-parse HEAD)" = "$(git rev-parse "$tag^{commit}")" ] || { echo "first: git checkout $tag" >&2; exit 1; }
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  "$0" "$tmp/out" >/dev/null
  gh release download "$tag" -p SHA256SUMS -D "$tmp/rel"
  if diff <(sort "$tmp/out/SHA256SUMS") <(sort "$tmp/rel/SHA256SUMS"); then
    echo "$tag: local build equals the release"
  else
    echo "$tag: MISMATCH between local build and release" >&2; exit 1
  fi
  exit 0
fi

out=${1:-dist}
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "working tree not clean" >&2; exit 1; }
commit=$(git rev-parse HEAD)
tag=$(git describe --tags --exact-match 2>/dev/null || echo dev)
mkdir -p "$out"
for t in ${TARGETS:-linux/amd64 linux/arm64 darwin/arm64 darwin/amd64}; do
  GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid= -X main.commit=$commit -X main.release=$tag" \
    -o "$out/mailcover-${t%/*}-${t#*/}" ./cmd/mailcover
done
(cd "$out" && sha mailcover-* > SHA256SUMS && cat SHA256SUMS)
