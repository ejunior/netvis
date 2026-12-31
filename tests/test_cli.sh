#!/bin/sh
set -eu

BIN="${1:-./netvis}"
fail=0

assert_eq() {
    name="$1"
    got="$2"
    want="$3"
    if [ "$got" != "$want" ]; then
        printf 'FAIL [%s]\n--- got ---\n%s\n--- want ---\n%s\n' "$name" "$got" "$want" >&2
        fail=$((fail + 1))
    fi
}

assert_rc() {
    name="$1"
    want_rc="$2"
    shift 2
    set +e
    "$@" >/dev/null 2>&1
    got_rc=$?
    set -e
    if [ "$got_rc" -ne "$want_rc" ]; then
        printf 'FAIL [%s]: exit %d, expected %d\n' "$name" "$got_rc" "$want_rc" >&2
        fail=$((fail + 1))
    fi
}

assert_rc "help" 0 "$BIN" -h
help_out="$("$BIN" -h)"
for needle in "Columns / data sources:" "iface" "addr" "vendor" "services"; do
    case "$help_out" in
        *"$needle"*) ;;
        *) printf 'FAIL [help-columns]: missing %s in --help output\n' "$needle" >&2; fail=$((fail + 1)) ;;
    esac
done
assert_rc "conflicting-modes" 2 "$BIN" -i -s
assert_rc "bad-max" 2 "$BIN" -m abc
assert_rc "bad-cidr" 2 "$BIN" notacidr
assert_rc "bad-cidr-trailing" 2 "$BIN" 10.0.0.1/24extra

ver="$("$BIN" -v)"
case "$ver" in
    netvis\ *) ;;
    *) printf 'FAIL [version]: unexpected output: %s\n' "$ver" >&2; fail=$((fail + 1)) ;;
esac

input=$(printf '%s\n' \
    'eth0	lan	192.168.1.0/24	192.168.1.1	00:11:22:33:44:55	router	-	Example Corp	ssh(OpenSSH_9.9),http(nginx)' \
    'wg0	vpn	10.8.0.0/16	-	-	-	-	-	-' \
    'wg0	vpn	10.8.0.0/24	10.8.0.2	-	me	self	-	ssh(OpenSSH_9.9)' \
    '-	none	172.16.0.0/24	-	-	-	-	-	-')

want_unicode=$(printf '%s\n' \
    'network' \
    '├── LAN' \
    '│   └── 192.168.1.0/24	[eth0]	256 addrs	1 up' \
    '│       └── 192.168.1.1	00:11:22:33:44:55	router	[Example Corp]	{ssh(OpenSSH_9.9),http(nginx)}' \
    '├── VPN' \
    '│   └── 10.8.0.0/16	[wg0]	65536 addrs' \
    '│       └── 10.8.0.0/24	[wg0]	256 addrs	1 up' \
    '│           └── 10.8.0.2	-	me	{ssh(OpenSSH_9.9)}	(this host)' \
    '└── UNREACHABLE' \
    '    └── 172.16.0.0/24	[-]	256 addrs	NOT CONNECTED (no route)')
got_unicode="$(printf '%s\n' "$input" | "$BIN" -t)"
assert_eq "tree-unicode" "$got_unicode" "$want_unicode"

want_ascii=$(printf '%s\n' \
    'network' \
    '`-- LAN' \
    '    `-- 192.168.1.0/24	[eth0]	256 addrs	1 up' \
    '        `-- 192.168.1.1	00:11:22:33:44:55	router	[Example Corp]	{ssh}')
got_ascii="$(printf 'eth0\tlan\t192.168.1.0/24\t192.168.1.1\t00:11:22:33:44:55\trouter\t-\tExample Corp\tssh\n' | "$BIN" -t -a)"
assert_eq "tree-ascii" "$got_ascii" "$want_ascii"

want_wrapped=$(printf '%s\n' \
    'network' \
    '`-- LAN' \
    '    `-- 192.168.1.0/24	[eth0]	256 addrs' \
    '                                1 up' \
    '        `-- 192.168.1.1	00:11:22:33:44:55' \
    '            router	[Example Corp]' \
    '            {ssh(OpenSSH_9.9),http(nginx)}')
got_wrapped="$(printf 'eth0\tlan\t192.168.1.0/24\t192.168.1.1\t00:11:22:33:44:55\trouter\t-\tExample Corp\tssh(OpenSSH_9.9),http(nginx)\n' | COLUMNS=45 "$BIN" -t -a)"
assert_eq "tree-wrapped" "$got_wrapped" "$want_wrapped"

want_wrapped_svc=$(printf '%s\n' \
    'network' \
    '`-- LAN' \
    '    `-- 192.168.1.0/24	[eth0]' \
    '        256 addrs	1 up' \
    '        `-- 192.168.1.1' \
    '            00:11:22:33:44:55' \
    '            router' \
    '            [Example Corp]' \
    '            {ssh(OpenSSH_9.9),' \
    '            http(nginx)}')
got_wrapped_svc="$(printf 'eth0\tlan\t192.168.1.0/24\t192.168.1.1\t00:11:22:33:44:55\trouter\t-\tExample Corp\tssh(OpenSSH_9.9),http(nginx)\n' | COLUMNS=35 "$BIN" -t -a)"
assert_eq "tree-wrapped-services" "$got_wrapped_svc" "$want_wrapped_svc"

got_piped="$("$BIN" -n -r -E 192.0.2.0/30)"
want_piped="$(printf '%s\n' '-	none	192.0.2.0/30	-	-	-	-	-	-')"
assert_eq "default-piped-tsv" "$got_piped" "$want_piped"

got_screen="$("$BIN" --screen -n -r -E -a 192.0.2.0/30)"
want_screen=$(printf '%s\n' \
    'network' \
    '`-- UNREACHABLE' \
    '    `-- 192.0.2.0/30	[-]	4 addrs	NOT CONNECTED (no route)')
assert_eq "screen-piped-tree" "$got_screen" "$want_screen"

multi_input=$(printf '%s\n' \
    'eth0	lan	192.168.1.0/24	192.168.1.1	00:11:22:33:44:55	gw	-	-	ssh,http' \
    'eth0	lan	192.168.1.0/24	192.168.1.100	00:11:22:33:44:66	workstation	self	-	ssh')
want_multi=$(printf '%s\n' \
    'network' \
    '`-- LAN' \
    '    `-- 192.168.1.0/24	[eth0]	256 addrs	2 up' \
    '        |-- 192.168.1.1  	00:11:22:33:44:55	gw         	{ssh,http}' \
    '        `-- 192.168.1.100	00:11:22:33:44:66	workstation	{ssh}	(this host)')
got_multi="$(printf '%s\n' "$multi_input" | COLUMNS=100 "$BIN" -t -a)"
assert_eq "tree-aligned-cells" "$got_multi" "$want_multi"

want_wrap_col3=$(printf '%s\n' \
    'network' \
    '`-- LAN' \
    '    `-- 192.168.1.0/24	[eth0]	256 addrs	1 up' \
    '        `-- 192.168.1.1	00:11:22:33:44:55	router	[Example Corp]' \
    '                                                {ssh(OpenSSH_9.9),http(nginx)}')
got_wrap_col3="$(printf 'eth0\tlan\t192.168.1.0/24\t192.168.1.1\t00:11:22:33:44:55\trouter\t-\tExample Corp\tssh(OpenSSH_9.9),http(nginx)\n' | COLUMNS=80 "$BIN" -t -a)"
assert_eq "tree-wrap-align-col3" "$got_wrap_col3" "$want_wrap_col3"

if [ "$fail" -ne 0 ]; then
    printf 'CLI tests: %d failed\n' "$fail" >&2
    exit 1
fi
printf 'CLI tests: OK\n'
