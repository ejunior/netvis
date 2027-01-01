# netvis - Network visualization

Discovers local LAN and VPN nodes, probes open services and banners without root, and renders them as a nested subnet tree.


By default, running `netvis` performs full discovery and enrichment: when `stdout` is a terminal, it renders a tab-separated nested subnet tree wrapped to the terminal width; when `stdout` is piped or redirected, it emits the headerless 9-column `TSV` table (equivalent to `-e`). Each stage can also be accessed individually via flags (`-i`, `-s`, `-e`, `-t`), keeping it composable with standard Unix tools.

```sh
netvis [OPTIONS] [CIDR...]
```

## Usage & Options

### Modes (mutually exclusive)
- *(default)* — Full discovery, enrichment, and tree display
- `-i`, `--ifaces` — List active IPv4 interface subnets and VPN routes from `/proc/net/route` (or classify given `CIDR...` arguments) as 4-column TSV: `iface kind cidr addr`
- `-s`, `--scan` — Discover hosts and emit 7-column TSV: `iface kind cidr ip mac host self`
- `-e`, `--enrich` — Discover, enrich, and emit 9-column TSV: `iface kind cidr ip mac host self vendor services`
- `-t`, `--tree` — Read 7- or 9-column TSV from `stdin` and render the tree

### Scan options
- `-n`, `--no-probe` — Passive mode: send no network traffic (skips TCP sweep, network DNS, Avahi, and port/banner probes; reads local ARP, `/etc/hosts`, and OUI database only)
- `-r`, `--no-dns` — Skip reverse DNS lookups
- `-m`, `--max MAX` — Skip probing subnets larger than `MAX` addresses (default `1024`)

### Enrichment options
- `-A`, `--no-avahi` — Do not query `avahi-browse` for mDNS hostnames and services
- `-V`, `--no-vendor` — Do not look up MAC vendors in the local IEEE OUI database (flags randomized MACs as `(random-mac)`)
- `-P`, `--no-ports` — Do not probe the 23 common TCP ports or grab SSH/VNC/HTTP/TLS banners
- `-E`, `--no-enrich` — Skip all enrichment (equivalent to `-A -V -P`)

### Display / info
- `-a`, `--ascii` — Use ASCII characters instead of Unicode box drawing
- `--screen` — Force terminal tree format even when output is piped
- `-v`, `--version` — Print version and exit
- `-h`, `--help` — Show help and exit

## Columns & Data Sources

Each TSV column emitted by `-i` (4 columns), `-s` (7 columns), and `-e` (9 columns) — and rendered by `-t` and the default tree view — is pulled from the sources below. Unavailable values are emitted as `-` (except `addr`, which uses `0.0.0.0`).

| Column | Modes | Tree display | Pulled from |
| --- | --- | --- | --- |
| `iface` | `-i`, `-s`, `-e` | `[iface]` (subnet line) | `getifaddrs(3)` (up, non-loopback IPv4 interfaces) and `/proc/net/route` (active `RTF_UP` VPN routes, or longest-prefix match for CLI `CIDR` args; `-` if no route matches) |
| `kind` | `-i`, `-s`, `-e` | `LAN` / `VPN` / `UNREACHABLE` group | Derived from `getifaddrs(3)` (`IFF_POINTOPOINT`) and VPN interface name prefixes (`vpn`), other active interfaces (`lan`), or unmatched CLI `CIDR` args (`none`) |
| `cidr` | `-i`, `-s`, `-e` | `network/prefix` (subnet line) | IPv4 address + netmask from `getifaddrs(3)`, non-default (`prefix > 0`) VPN routes from `/proc/net/route`, or normalized CLI `CIDR` arguments |
| `addr` | `-i` | *(not shown)* | Local IPv4 address on `iface` from `getifaddrs(3)`, or `0.0.0.0` if `kind` is `none` or no IPv4 address is assigned |
| `ip` | `-s`, `-e` | `ip` (host line) | Local interface IP (`addr`) if inside `cidr`; non-blocking TCP connect probes on ports 80, 443, and 22 (accept or `ECONNREFUSED`; probes both addresses on RFC 3021 `/31` links; skipped with `-n` or above `-m MAX`); and complete entries (`flags & 0x2`) in `/proc/net/arp` matching `iface` and `cidr` |
| `mac` | `-s`, `-e` | `mac` (host line) | For `self`, `/sys/class/net/<iface>/address` when `/sys/class/net/<iface>/type` is `1` (`ARPHRD_ETHER`; skips L3 interfaces and all-zero MACs). For remote hosts, complete entries in `/proc/net/arp` |
| `host` | `-s`, `-e` | `host` (host line) | `/etc/hosts`, then bounded parallel UDP reverse DNS (`PTR`) queries against `/etc/resolv.conf` (skipped with `-r`; network queries skipped with `-n`); if unresolved during enrichment (`-e` / default, non-passive), falls back to mDNS from `avahi-browse -arpt` with a bounded timeout (skipped with `-A` or `-E`) |
| `self` | `-s`, `-e` | `(this host)` | `self` when `ip` matches the local IPv4 address on `iface` from `getifaddrs(3)`, otherwise `-` |
| `vendor` | `-e` | `[vendor]` | First 3 octets (OUI) of `mac`: `(random-mac)` if bit 1 (`0x02`) of the first octet is set (locally-administered MAC), otherwise single-pass lookup in the first readable OUI database among `/usr/share/ieee-data/oui.txt`, `/var/lib/ieee-data/oui.txt`, and `/usr/share/hwdata/oui.txt` (skipped with `-V` or `-E`) |
| `services` | `-e` | `{services}` | Merged and deduplicated by name from `avahi-browse -arpt` mDNS service types with a bounded timeout (IPv4; skipped with `-n`/`-A`/`-E`) and non-blocking TCP probes on 23 common ports (skipped with `-n`/`-P`/`-E`) |

Notes:
- **VPN interface name prefixes:** `tun`, `tap`, `wg`, `tailscale`, `ppp`, `zt`, `ipsec`, `vti`, `nordlynx`, `proton`, `mullvad`, `utun` (in addition to any interface with `IFF_POINTOPOINT`).
- **Service banners (`services`):** greeting lines on SSH (`22`) and VNC (`5900`); HTML `<title>` (falling back to HTTP `Server:`) via `GET / HTTP/1.0` on HTTP ports (`80`, `3000`, `8000`, `8080`, `9000`, `9090`); leaf certificate Subject CN via TLS 1.2 ClientHello on TLS ports (`443`, `8006`, `8443`); and port-only detection on the remaining 12 ports (`23`, `53`, `139`, `445`, `548`, `631`, `1883`, `3306`, `3389`, `5432`, `6379`, `9100`).

## Examples

```sh
# Full tree visualization (default)
netvis

# Check specific subnets with ASCII tree characters
netvis -a 10.8.0.0/24 10.8.1.0/24

# Filter VPN hosts via Unix pipes and re-render as a tree
netvis -e | awk -F'\t' '$2 == "vpn"' | netvis -t

# List detected interfaces and VPN routes only
netvis -i
```

## Example output

```text
network
├── LAN
│   └── 192.168.1.0/24  [wlan0]  256 addrs  3 up
│       ├── 192.168.1.1  00:11:22:33:44:55  _gateway  [Example Router Corp.]  {ssh(dropbear),http(micro_httpd)}
│       ├── 192.168.1.24  a2:34:56:78:9a:bc  -  [(random-mac)]
│       └── 192.168.1.10  00:11:22:aa:bb:cc  workstation  [Example Corp.]  {ssh(OpenSSH_9.9)}  (this host)
└── VPN
    ├── 10.8.0.0/24  [wg0]  256 addrs  2 up
    │   ├── 10.8.0.1  -  router.local  {dns,http,https(router.example.local)}
    │   └── 10.8.0.20  -  git.example.local  {ssh(OpenSSH_9.9),http(nginx),https(git.example.local)}
    └── 10.8.1.0/24  [wg0]  256 addrs  1 up
        ├── 10.8.1.10  -  workstation  {ssh(OpenSSH_9.9)}  (this host)
        └── 10.8.1.10/32  [wg0]  1 addrs  1 up
            └── 10.8.1.10  -  workstation  {ssh(OpenSSH_9.9)}  (this host)
```

## Build & install

### Quick install (`curl | sh`)
```sh
curl -fsSL https://raw.githubusercontent.com/ejunior/netvis/main/install.sh | sh
```
Installs to `~/.local/bin` and `$XDG_DATA_HOME/man/man1` without `sudo` (or `/usr/local` when run as `root` / with `sudo`). To remove:
```sh
curl -fsSL https://raw.githubusercontent.com/ejunior/netvis/main/remove.sh | sh
```

### From GitHub Releases
Download the latest `netvis-v*-linux-x86_64.tar.gz` or `netvis-v*-linux-arm64.tar.gz` (and optional `.sha256` checksum) from [Releases](https://github.com/ejunior/netvis/releases), verify, extract, and run `./install.sh` (or `./remove.sh` to uninstall):

```sh
sha256sum -c netvis-v1.2.2-linux-x86_64.tar.gz.sha256
tar -xzf netvis-v1.2.2-linux-x86_64.tar.gz
cd netvis-v1.2.2-linux-x86_64
./install.sh        # installs to ~/.local (or /usr/local with sudo)
./remove.sh         # uninstalls
```

### From source
Requirements: Linux, a C23 compiler (GCC 14+ or Clang 18+ supporting `-std=gnu23`), and `make`. No external libraries are needed.

```sh
make
make install        # installs to ~/.local/bin and $XDG_DATA_HOME/man/man1 without sudo
sudo make install   # installs netvis and man/netvis.1 to /usr/local (override with PREFIX=...)
make remove         # removes from ~/.local/bin and $XDG_DATA_HOME/man/man1 (use sudo for /usr/local)
```

Optional runtime enhancements (skipped if missing):
- `avahi-browse` for mDNS hostname and service discovery
- An IEEE OUI database at `/usr/share/ieee-data/oui.txt`, `/var/lib/ieee-data/oui.txt`, or `/usr/share/hwdata/oui.txt`

## Development

```sh
make test        # run C23 unit tests and CLI integration tests
make test-asan   # run tests under AddressSanitizer + UndefinedBehaviorSanitizer
make memcheck    # run Valgrind leak/error checks
make lint        # run clang-tidy using .clang-tidy
make profile     # build with gprof and profile tree rendering on synthetic TSV
```

## Documentation

```sh
man -l man/netvis.1   # before installing
man netvis            # after installing
```
