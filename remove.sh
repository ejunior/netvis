#!/bin/sh
set -eu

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

rm -f "${BINDIR}/netvis" "${MANDIR}/netvis.1"
printf 'Removed netvis from %s and %s\n' "$BINDIR" "$MANDIR"
