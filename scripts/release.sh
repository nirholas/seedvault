#!/usr/bin/env sh
# Build, checksum and sign a Seedvault release into ./dist.
#
#   scripts/release.sh v0.1.1 /path/to/release-signing.pem
#
# Produces the 15 binaries (3 programs x 5 targets), SHA256SUMS.txt and
# SHA256SUMS.txt.sig (raw 64-byte Ed25519 signature over SHA256SUMS.txt), then
# checks the signature against the public key pinned in pkg/updater. Needs Go,
# sha256sum (or shasum) and OpenSSL 3. Publishing is a separate step:
#   gh release create v0.1.1 dist/* --title v0.1.1 --notes-file <notes>
set -eu

TAG="${1:?usage: scripts/release.sh <tag> <signing-key.pem>}"
KEY="${2:?usage: scripts/release.sh <tag> <signing-key.pem>}"
case "$TAG" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "error: tag must look like v1.2.3" >&2; exit 1 ;; esac
[ -r "$KEY" ] || { echo "error: cannot read signing key $KEY" >&2; exit 1; }

cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist
export CGO_ENABLED=0
for pair in "linux amd64" "linux arm64" "darwin amd64" "darwin arm64" "windows amd64"; do
  set -- $pair
  ext=""; [ "$1" = "windows" ] && ext=".exe"
  for prog in seedvault seedvault-seeder seedvault-api; do
    echo "[release] $prog $1/$2"
    GOOS=$1 GOARCH=$2 go build -trimpath -ldflags="-s -w" -o "dist/${prog}-$1-$2${ext}" "./cmd/${prog}"
  done
done

cd dist
if command -v sha256sum >/dev/null 2>&1; then sha256sum -- * > SHA256SUMS.txt; else shasum -a 256 -- * > SHA256SUMS.txt; fi
openssl pkeyutl -sign -inkey "$KEY" -rawin -in SHA256SUMS.txt -out SHA256SUMS.txt.sig

# Check against the key the clients pin, not just the one we signed with.
PINNED=$(sed -n 's/^[[:space:]]*"\([0-9a-f]\{64\}\)",$/\1/p' ../pkg/updater/updater.go | head -1)
printf '302a300506032b6570032100%s' "$PINNED" | xxd -r -p 2>/dev/null > pinned.der \
  || python3 -c "import sys;sys.stdout.buffer.write(bytes.fromhex('302a300506032b6570032100$PINNED'))" > pinned.der
openssl pkey -pubin -inform DER -in pinned.der -out pinned.pem
openssl pkeyutl -verify -pubin -inkey pinned.pem -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
rm -f pinned.der pinned.pem
echo "[release] dist/ ready for $TAG: $(ls | wc -l | tr -d ' ') files, signature matches the pinned key"
