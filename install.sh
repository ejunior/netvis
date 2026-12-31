#!/bin/sh
set -eu

REPO="ejunior/netvis"
VERSION="${VERSION:-}"

resolve_dirs() {
    if [ -n "${PREFIX:-}" ] || [ -n "${DESTDIR:-}" ]; then
        p="${PREFIX:-/usr/local}"
        d="${DESTDIR:-}"
        BINDIR="${d}${p}/bin"
        MANDIR="${d}${p}/share/man/man1"
    elif [ "$(id -u)" -eq 0 ]; then
        BINDIR="/usr/local/bin"
        MANDIR="/usr/local/share/man/man1"
    else
        BINDIR="${HOME}/.local/bin"
        MANDIR="${XDG_DATA_HOME:-${HOME}/.local/share}/man/man1"
    fi
}

do_remove() {
    resolve_dirs
    rm -f "${BINDIR}/netvis" "${MANDIR}/netvis.1"
    printf 'Removed netvis from %s and %s\n' "$BINDIR" "$MANDIR"
}

if [ "${1:-}" = "--remove" ] || [ "${1:-}" = "remove" ]; then
    do_remove
    exit 0
fi

resolve_dirs

# Local binary tarball mode (when run inside extracted netvis-v*-linux-* directory)
if [ -f "./bin/netvis" ] && [ -f "./share/man/man1/netvis.1" ]; then
    install -d "$BINDIR" "$MANDIR"
    install -m755 "./bin/netvis" "${BINDIR}/netvis"
    install -m644 "./share/man/man1/netvis.1" "${MANDIR}/netvis.1"
    printf 'Installed netvis to %s\n' "$BINDIR/netvis"
    exit 0
fi

os="$(uname -s)"
if [ "$os" != "Linux" ]; then
    printf 'netvis: unsupported OS "%s" (Linux only)\n' "$os" >&2
    exit 1
fi

arch_raw="$(uname -m)"
case "$arch_raw" in
    x86_64|amd64)   arch="x86_64" ;;
    aarch64|arm64)  arch="arm64" ;;
    *)
        printf 'netvis: unsupported architecture "%s"\n' "$arch_raw" >&2
        exit 1
        ;;
esac

if ! command -v curl >/dev/null 2>&1; then
    printf 'netvis: curl is required\n' >&2
    exit 1
fi

if [ -z "$VERSION" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | \
        sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "$VERSION" ]; then
        printf 'netvis: could not determine latest release version\n' >&2
        exit 1
    fi
fi

pkg="netvis-${VERSION}-linux-${arch}"
base_url="https://github.com/${REPO}/releases/download/${VERSION}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

printf 'Downloading %s...\n' "${pkg}.tar.gz"
curl -fsSL -o "${tmp}/${pkg}.tar.gz" "${base_url}/${pkg}.tar.gz"
curl -fsSL -o "${tmp}/${pkg}.tar.gz.sha256" "${base_url}/${pkg}.tar.gz.sha256"

(cd "$tmp" && sha256sum -c "${pkg}.tar.gz.sha256")
tar -C "$tmp" -xzf "${tmp}/${pkg}.tar.gz"

install -d "$BINDIR" "$MANDIR"
install -m755 "${tmp}/${pkg}/bin/netvis" "${BINDIR}/netvis"
install -m644 "${tmp}/${pkg}/share/man/man1/netvis.1" "${MANDIR}/netvis.1"

printf 'Installed netvis %s to %s\n' "$VERSION" "$BINDIR/netvis"
