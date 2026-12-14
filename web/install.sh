#!/usr/bin/env sh
# Seedvault one-line CLI installer (Ed25519-signed checksums, SHA-256 verified):
#   curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/main/web/install.sh | sh
# Optional env vars:
#   SEEDVAULT_INSTALL_ALL=1          Install seedvault, seedvault-seeder, and seedvault-api
#   SEEDVAULT_BINS="seedvault ..."    Explicit space-separated binary list to install
#   SEEDVAULT_VERSION=v0.1.1         Pin a specific release tag (default: latest)
#   SEEDVAULT_INSTALL_DIR=~/.local/bin
#   SEEDVAULT_REQUIRE_SIGNATURE=1    Fail instead of warning when OpenSSL 3 is not available
#                                    to check the release signature
set -eu

REPO="${SEEDVAULT_GITHUB_REPO:-nirholas/seedvault}"
VERSION="${SEEDVAULT_VERSION:-}"
USER_INSTALL_DIR="${SEEDVAULT_INSTALL_DIR:-}"
INSTALL_DIR="${USER_INSTALL_DIR:-/usr/local/bin}"

case "$REPO" in
  */*) ;;
  *)
    echo "error: invalid SEEDVAULT_GITHUB_REPO: $REPO" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required to install Seedvault" >&2
  exit 1
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

case "$OS" in
  linux|darwin) ;;
  *)
    echo "error: unsupported OS: $OS (download Windows binaries from https://github.com/${REPO}/releases)" >&2
    exit 1
    ;;
esac

if [ -n "${SEEDVAULT_BINS:-}" ]; then
  BINS="$SEEDVAULT_BINS"
elif [ "${SEEDVAULT_INSTALL_ALL:-0}" = "1" ] || [ "${SEEDVAULT_INSTALL_ALL:-false}" = "true" ]; then
  BINS="seedvault seedvault-seeder seedvault-api"
else
  BINS="seedvault"
fi

if [ -n "$VERSION" ]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
else
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
fi
SUMS_URL="${BASE_URL}/SHA256SUMS.txt"

if command -v sha256sum >/dev/null 2>&1; then
  HASH_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  HASH_TOOL="shasum"
else
  echo "error: neither sha256sum nor shasum found; refusing to install unverified binary" >&2
  exit 1
fi

WORKDIR="$(mktemp -d)"
cleanup() {
  rm -rf "$WORKDIR"
}
trap cleanup EXIT INT TERM

echo "[seedvault] downloading SHA-256 manifest from ${SUMS_URL}..."
curl -fsSL --proto '=https' --tlsv1.2 "$SUMS_URL" -o "${WORKDIR}/SHA256SUMS.txt"
if ! curl -fsSL --proto '=https' --tlsv1.2 "${SUMS_URL}.sig" -o "${WORKDIR}/SHA256SUMS.txt.sig"; then
  echo "error: release has no SHA256SUMS.txt.sig; refusing to install an unsigned release" >&2
  exit 1
fi

# Pinned Ed25519 release key (same key as pkg/updater and the npm launcher). The private key is
# not in the repository or the release assets, so swapping assets cannot re-sign SHA256SUMS.txt.
cat > "${WORKDIR}/release-key.pem" <<'PEM'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAp7XnvZdCItbMIubxefy1k73KVsSHPEdNKE6qf2vFE8c=
-----END PUBLIC KEY-----
PEM
if command -v openssl >/dev/null 2>&1 && openssl version 2>/dev/null | grep -Eq '^OpenSSL [3-9]'; then
  if openssl pkeyutl -verify -pubin -inkey "${WORKDIR}/release-key.pem" -rawin \
      -in "${WORKDIR}/SHA256SUMS.txt" -sigfile "${WORKDIR}/SHA256SUMS.txt.sig" >/dev/null 2>&1; then
    echo "[seedvault] release signature verified (Ed25519, pinned key)"
  else
    echo "error: SHA256SUMS.txt signature does not match the pinned Seedvault release key!" >&2
    exit 1
  fi
elif [ "${SEEDVAULT_REQUIRE_SIGNATURE:-0}" = "1" ]; then
  echo "error: OpenSSL 3 is required to check the release signature (SEEDVAULT_REQUIRE_SIGNATURE=1)" >&2
  exit 1
else
  echo "[seedvault] warning: OpenSSL 3 not found, so the release signature was not checked (SHA-256 only)." >&2
  echo "[seedvault]          Install OpenSSL 3 and re-run, or set SEEDVAULT_REQUIRE_SIGNATURE=1 to make this an error." >&2
fi

# Choose writable install directory (fall back cleanly to ~/.local/bin if sudo is unavailable)
USE_SUDO=0
if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ]; then
  USE_SUDO=0
elif [ -z "$USER_INSTALL_DIR" ] && ! command -v sudo >/dev/null 2>&1; then
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
  USE_SUDO=0
elif [ ! -d "$INSTALL_DIR" ] && mkdir -p "$INSTALL_DIR" 2>/dev/null; then
  USE_SUDO=0
else
  if command -v sudo >/dev/null 2>&1; then
    USE_SUDO=1
  else
    echo "error: ${INSTALL_DIR} is not writable and sudo is unavailable; re-run with SEEDVAULT_INSTALL_DIR=\$HOME/.local/bin" >&2
    exit 1
  fi
fi

for BIN in $BINS; do
  case "$BIN" in
    seedvault|seedvault-seeder|seedvault-api) ;;
    *)
      echo "error: unsupported Seedvault binary name: $BIN" >&2
      exit 1
      ;;
  esac

  ASSET="${BIN}-${OS}-${ARCH}"
  BIN_URL="${BASE_URL}/${ASSET}"

  EXPECTED_SHA="$(awk -v bin="$ASSET" '$2 == bin || $2 == ("*" bin) { print $1; exit }' "${WORKDIR}/SHA256SUMS.txt")"
  if [ -z "$EXPECTED_SHA" ]; then
    echo "error: checksum entry for ${ASSET} not found in SHA256SUMS.txt" >&2
    exit 1
  fi

  echo "[seedvault] downloading ${BIN_URL}..."
  curl -fsSL --proto '=https' --tlsv1.2 "$BIN_URL" -o "${WORKDIR}/${ASSET}"

  if [ "$HASH_TOOL" = "sha256sum" ]; then
    ACTUAL_SHA="$(sha256sum "${WORKDIR}/${ASSET}" | awk '{ print $1 }')"
  else
    ACTUAL_SHA="$(shasum -a 256 "${WORKDIR}/${ASSET}" | awk '{ print $1 }')"
  fi

  if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    echo "error: SHA-256 mismatch for ${ASSET}!" >&2
    echo "  expected: ${EXPECTED_SHA}" >&2
    echo "  actual  : ${ACTUAL_SHA}" >&2
    exit 1
  fi
  echo "[seedvault] SHA-256 verified for ${BIN} (${ACTUAL_SHA})"
  chmod 0755 "${WORKDIR}/${ASSET}"

  if [ "$USE_SUDO" = "1" ]; then
    echo "[seedvault] installing ${BIN} to ${INSTALL_DIR} (requires sudo)..."
    sudo mkdir -p "$INSTALL_DIR"
    sudo mv "${WORKDIR}/${ASSET}" "${INSTALL_DIR}/${BIN}"
  else
    mv "${WORKDIR}/${ASSET}" "${INSTALL_DIR}/${BIN}"
  fi
done

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "[seedvault] note: add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

echo "[seedvault] installed (${BINS})!"
echo "  Seed existing HF cache (0 extra disk) : seedvault seed-hf-cache --seed"
echo "  Pull & auto-seed a model              : seedvault pull Qwen/Qwen3-0.6B-FP8 --seed"
echo "  Install full suite (+ seedvault-seeder): curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/main/web/install.sh | SEEDVAULT_INSTALL_ALL=1 sh"
