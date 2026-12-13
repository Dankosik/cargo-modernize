#!/bin/sh
set -eu

REPO="Dankosik/cargo-modernize"
BIN_NAME="cargo-modernize"
INSTALL_DIR="${INSTALL_DIR:-${CARGO_HOME:-$HOME/.cargo}/bin}"
VERSION="${VERSION:-}"

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        printf 'error: required command "%s" not found in PATH\n' "$1" >&2
        exit 1
    fi
}

need_cmd awk
need_cmd curl
need_cmd install
need_cmd mktemp
need_cmd tar
need_cmd uname

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}" in
    Linux)
        case "${ARCH}" in
            x86_64 | amd64) TARGET="x86_64-unknown-linux-gnu" ;;
            aarch64 | arm64) TARGET="aarch64-unknown-linux-gnu" ;;
            *)
                printf 'error: unsupported Linux architecture: %s\n' "${ARCH}" >&2
                exit 1
                ;;
        esac
        ;;
    Darwin)
        case "${ARCH}" in
            x86_64 | amd64) TARGET="x86_64-apple-darwin" ;;
            aarch64 | arm64) TARGET="aarch64-apple-darwin" ;;
            *)
                printf 'error: unsupported macOS architecture: %s\n' "${ARCH}" >&2
                exit 1
                ;;
        esac
        ;;
    *)
        printf 'error: unsupported OS "%s". Download a Windows zip from https://github.com/%s/releases or run "cargo binstall cargo-modernize".\n' "${OS}" "${REPO}" >&2
        exit 1
        ;;
esac

if [ -z "${VERSION}" ]; then
    LATEST_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    VERSION="${LATEST_URL##*/}"
    case "${VERSION}" in
        v*) ;;
        *)
            printf 'error: failed to resolve latest release tag (got "%s"). Set VERSION=v0.1.0 explicitly.\n' "${VERSION}" >&2
            exit 1
            ;;
    esac
fi

case "${VERSION}" in
    v*) ;;
    *) VERSION="v${VERSION}" ;;
esac

if ! printf '%s\n' "${VERSION}" | awk '/^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z-]+)*)?$/ { ok = 1 } END { exit(NR == 1 && ok ? 0 : 1) }'; then
    printf 'error: invalid VERSION "%s" (expected semver tag like v0.3.6)\n' "${VERSION}" >&2
    exit 1
fi

ARCHIVE="${BIN_NAME}-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMPDIR_PATH="$(mktemp -d)"
cleanup() {
    rm -rf "${TMPDIR_PATH}"
}
trap cleanup EXIT INT TERM

printf 'Downloading %s (%s)...\n' "${BIN_NAME}" "${VERSION}"
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR_PATH}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/${ARCHIVE}.sha256" -o "${TMPDIR_PATH}/${ARCHIVE}.sha256"

if [ "${SKIP_CHECKSUM:-0}" != "1" ]; then
    EXPECTED="$(awk 'NR == 1 {print $1}' "${TMPDIR_PATH}/${ARCHIVE}.sha256")"
    if [ -z "${EXPECTED}" ]; then
        printf 'error: empty SHA-256 checksum in %s.sha256\n' "${ARCHIVE}" >&2
        exit 1
    fi
    if ! printf '%s\n' "${EXPECTED}" | awk 'length($0) == 64 && /^[0-9a-fA-F]+$/ { ok = 1 } END { exit(NR == 1 && ok ? 0 : 1) }'; then
        printf 'error: invalid SHA-256 checksum "%s" in %s.sha256\n' "${EXPECTED}" "${ARCHIVE}" >&2
        exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL="$(sha256sum "${TMPDIR_PATH}/${ARCHIVE}" | awk 'NR == 1 {print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL="$(shasum -a 256 "${TMPDIR_PATH}/${ARCHIVE}" | awk 'NR == 1 {print $1}')"
    else
        printf 'error: neither sha256sum nor shasum found to verify checksum (set SKIP_CHECKSUM=1 to bypass)\n' >&2
        exit 1
    fi
    if [ -z "${ACTUAL}" ] || [ "${EXPECTED}" != "${ACTUAL}" ]; then
        printf 'error: SHA-256 mismatch for %s\n  expected: %s\n  actual:   %s\n' "${ARCHIVE}" "${EXPECTED}" "${ACTUAL}" >&2
        exit 1
    fi
fi

tar -xzf "${TMPDIR_PATH}/${ARCHIVE}" -C "${TMPDIR_PATH}"
mkdir -p "${INSTALL_DIR}"
install -m 755 "${TMPDIR_PATH}/${BIN_NAME}-${VERSION}-${TARGET}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"

printf 'Installed %s to %s/%s\n' "${BIN_NAME}" "${INSTALL_DIR}" "${BIN_NAME}"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        printf 'Note: add %s to your PATH to run "cargo modernize" directly.\n' "${INSTALL_DIR}"
        ;;
esac
