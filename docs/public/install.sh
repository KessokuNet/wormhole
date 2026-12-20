#!/bin/sh
# Install wormhole from the static binaries published on GitHub Releases.
#
# Usage:
#   curl -fsSL https://wormhole.nijika.dev/install.sh | sh
#   curl -fsSL https://wormhole.nijika.dev/install.sh | WORMHOLE_VERSION=v0.1.0 sh
#
# Environment variables:
#   WORMHOLE_VERSION      Release tag to install, for example v0.1.0.
#                       The default, latest, installs the latest release.
#   WORMHOLE_INSTALL_DIR  Directory to install into. The default is
#                       /usr/local/bin when it is writable (with sudo when
#                       available), otherwise ~/.local/bin.
#   WORMHOLE_REPO         GitHub repository to download from.
#                       The default is KessokuNet/wormhole.
set -eu

repo="${WORMHOLE_REPO:-KessokuNet/wormhole}"
version="${WORMHOLE_VERSION:-latest}"

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf '%s\n' \
        'Install wormhole from the static binaries on GitHub Releases.' \
        '' \
        'Usage: sh install.sh [--help]' \
        '' \
        'Environment variables:' \
        '  WORMHOLE_VERSION      Release tag, for example v0.1.0 (default: latest)' \
        '  WORMHOLE_INSTALL_DIR  Install directory (default: /usr/local/bin if' \
        '                        writable, otherwise ~/.local/bin)' \
        '  WORMHOLE_REPO         GitHub repository (default: KessokuNet/wormhole)'
}

if [ "$#" -gt 0 ]; then
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown argument: $1 (try --help)"
            ;;
    esac
fi

# Map the host to a release target triple. The Linux binaries are static
# musl builds, so they also run on glibc distributions.
os_name="$(uname -s)"
arch_name="$(uname -m)"

if [ "$os_name" = "Darwin" ] && [ "$arch_name" = "x86_64" ]; then
    # A terminal under Rosetta reports x86_64 on Apple Silicon. Prefer the
    # native arm64 binary in that case.
    translated="$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')"
    if [ "$translated" = "1" ]; then
        arch_name="aarch64"
    fi
fi

case "$os_name:$arch_name" in
    Linux:x86_64)
        target="x86_64-unknown-linux-musl"
        ;;
    Linux:aarch64|Linux:arm64)
        target="aarch64-unknown-linux-musl"
        ;;
    Darwin:x86_64)
        target="x86_64-apple-darwin"
        ;;
    Darwin:aarch64|Darwin:arm64)
        target="aarch64-apple-darwin"
        ;;
    *)
        fail "unsupported platform: $os_name/$arch_name. Prebuilt binaries exist for Linux and macOS on x86_64 and aarch64; build from source instead (cargo build --release)."
        ;;
esac

# Accept a bare version number (0.1.0) as well as a tag (v0.1.0).
case "$version" in
    latest|v*)
        ;;
    *)
        version="v$version"
        ;;
esac

asset="wormhole-$target"
if [ "$version" = "latest" ]; then
    base_url="https://github.com/$repo/releases/latest/download"
else
    base_url="https://github.com/$repo/releases/download/$version"
fi
binary_url="$base_url/$asset"
checksum_url="$base_url/$asset.sha256"

# Decide where to install before downloading, so a bad destination fails fast.
needs_sudo=0
if [ -n "${WORMHOLE_INSTALL_DIR:-}" ]; then
    install_dir="$WORMHOLE_INSTALL_DIR"
elif [ -w "/usr/local/bin" ]; then
    install_dir="/usr/local/bin"
elif command -v sudo >/dev/null 2>&1; then
    install_dir="/usr/local/bin"
    needs_sudo=1
else
    install_dir="$HOME/.local/bin"
fi
if [ "$needs_sudo" = "0" ] && [ ! -w "$install_dir" ] && [ -e "$install_dir" ]; then
    if command -v sudo >/dev/null 2>&1; then
        needs_sudo=1
    else
        fail "$install_dir is not writable and sudo was not found. Set WORMHOLE_INSTALL_DIR to a writable directory."
    fi
fi

if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    fail "curl or wget is required to download the binary."
fi

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1"
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r "$1"
    else
        return 1
    fi
}
if ! sha256_of /dev/null >/dev/null 2>&1; then
    fail "a SHA-256 tool is required for verification (install sha256sum, shasum, or openssl)."
fi

download() {
    # $1 is the URL, $2 is the destination file.
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$2" "$1"
    else
        wget -q -O "$2" "$1"
    fi
}

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT
trap 'exit 1' INT TERM

printf 'Downloading %s (%s)\n' "$asset" "$version"
download "$binary_url" "$tmp_dir/wormhole" ||
    fail "download failed: $binary_url. Check that release $version publishes $asset (see https://github.com/$repo/releases)."
download "$checksum_url" "$tmp_dir/$asset.sha256" ||
    fail "download failed: $checksum_url. The release does not publish checksums; refusing to install an unverified binary."

expected="$(awk 'NR == 1 { print $1 }' "$tmp_dir/$asset.sha256" | tr '[:upper:]' '[:lower:]')"
case "$expected" in
    *[!0-9a-f]*|'')
        fail "checksum file did not contain a SHA-256 hash: $checksum_url"
        ;;
esac
if [ "${#expected}" -ne 64 ]; then
    fail "checksum file did not contain a SHA-256 hash: $checksum_url"
fi

actual="$(sha256_of "$tmp_dir/wormhole" | awk '{ print $1 }' | tr '[:upper:]' '[:lower:]')"
if [ "$actual" != "$expected" ]; then
    fail "checksum mismatch for $asset: expected $expected, got $actual. Refusing to install."
fi
printf 'Checksum verified (SHA-256 %s)\n' "$actual"

printf 'Installing wormhole to %s\n' "$install_dir/wormhole"
if [ "$needs_sudo" = "1" ]; then
    sudo mkdir -p "$install_dir"
    if command -v install >/dev/null 2>&1; then
        sudo install -m 0755 "$tmp_dir/wormhole" "$install_dir/wormhole"
    else
        sudo cp "$tmp_dir/wormhole" "$install_dir/wormhole"
        sudo chmod 0755 "$install_dir/wormhole"
    fi
else
    mkdir -p "$install_dir"
    if command -v install >/dev/null 2>&1; then
        install -m 0755 "$tmp_dir/wormhole" "$install_dir/wormhole"
    else
        cp "$tmp_dir/wormhole" "$install_dir/wormhole"
        chmod 0755 "$install_dir/wormhole"
    fi
fi

installed_version="$("$install_dir/wormhole" --version 2>/dev/null || printf 'unknown')"
printf 'Installed wormhole %s to %s/wormhole\n' "$installed_version" "$install_dir"

case ":$PATH:" in
    *":$install_dir:"*)
        ;;
    *)
        printf 'Note: %s is not on your PATH. Add it, or run %s/wormhole directly.\n' "$install_dir" "$install_dir"
        ;;
esac
