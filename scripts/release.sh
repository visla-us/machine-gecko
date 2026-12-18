#!/usr/bin/env bash
# Build release artifacts into dist/ (binaries for macOS/Linux, skill tarball,
# SHA256SUMS). Maintainers run this from a clean checkout and upload dist/* to
# the release page.
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.1.1}"
DIST="${DIST_DIR:-dist}"

command -v go >/dev/null || { echo "release: go not found" >&2; exit 1; }

rm -rf "$DIST"
mkdir -p "$DIST"

for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  out="$DIST/gecko-$os-$arch"
  echo "building $out"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$out" .
done

tar --uid 0 --gid 0 --uname root --gname root -czf "$DIST/machine-gecko-skill.tar.gz" -C . skill
cp install.sh "$DIST/install.sh"

(
  cd "$DIST"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum gecko-* machine-gecko-skill.tar.gz > SHA256SUMS
  else
    shasum -a 256 gecko-* machine-gecko-skill.tar.gz > SHA256SUMS
  fi
)

if [ -f RELEASE_NOTES.md ]; then
  cp RELEASE_NOTES.md "$DIST/RELEASE_NOTES.md"
fi

echo "release v$VERSION artifacts in $DIST/:"
ls -lh "$DIST"
echo
echo "SHA256SUMS:"
cat "$DIST/SHA256SUMS"
