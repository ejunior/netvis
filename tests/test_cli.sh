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
want_piped="$("$BIN" -e -n -r -E 192.0.2.0/30)"
assert_eq "default-piped-tsv" "$got_piped" "$want_piped"

got_screen="$("$BIN" --screen -n -r -E -a 192.0.2.0/30)"
want_screen="$("$BIN" -e -n -r -E 192.0.2.0/30 | "$BIN" -t -a)"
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

# Regression: identical CIDRs on different interfaces must remain separate.
cross_iface_input=$(printf '%s\n' \
    'eth0	lan	192.168.1.0/24	192.168.1.10	00:11:22:33:44:55	eth-host	-	-	-' \
    'wlan0	lan	192.168.1.0/24	192.168.1.20	00:11:22:33:44:66	wifi-host	-	-	-')
want_cross_iface=$(printf '%s\n' \
    'network' \
    '`-- LAN' \
    '    |-- 192.168.1.0/24	[eth0]	256 addrs	1 up' \
    '    |   `-- 192.168.1.10	00:11:22:33:44:55	eth-host' \
    '    `-- 192.168.1.0/24	[wlan0]	256 addrs	1 up' \
    '        `-- 192.168.1.20	00:11:22:33:44:66	wifi-host')
got_cross_iface="$(printf '%s\n' "$cross_iface_input" | "$BIN" -t -a)"
assert_eq "tree-cross-iface-separate" "$got_cross_iface" "$want_cross_iface"

# Regression: tree must not silently truncate at 1,024 hosts per subnet.
large_tree="$(awk 'BEGIN {
    for (i = 0; i < 1100; i++) {
        printf "eth0\tlan\t10.0.0.0/20\t10.0.%d.%d\t-\th%d\t-\t-\t-\n", int(i/256), i%256, i
    }
}' | "$BIN" -t -a)"
case "$large_tree" in
    *"1100 up"*"10.0.4.75"*) ;;
    *) printf 'FAIL [tree-no-1024-truncation]: missing 1100 up or 1100th host\n' >&2; fail=$((fail + 1)) ;;
esac

# Regression: passive mode (-n) must skip hanging avahi-browse.
stub_dir="$(mktemp -d /tmp/netvis-cli-avahi-XXXXXX)"
cat >"$stub_dir/avahi-browse" <<'EOF'
#!/bin/sh
exec sleep 30
EOF
chmod 0755 "$stub_dir/avahi-browse"
t_start="$(date +%s)"
PATH="$stub_dir:$PATH" "$BIN" -e -n 192.0.2.0/30 >/dev/null
t_end="$(date +%s)"
rm -rf "$stub_dir"
if [ $((t_end - t_start)) -ge 5 ]; then
    printf 'FAIL [passive-skips-avahi]: took %ds\n' "$((t_end - t_start))" >&2
    fail=$((fail + 1))
fi

if [ "$fail" -ne 0 ]; then
    printf 'CLI tests: %d failed\n' "$fail" >&2
    exit 1
fi
printf 'CLI tests: OK\n'
