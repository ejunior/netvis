# netvis - Network visualization

Discovers local LAN and VPN nodes, probes open services and banners without root, and renders them as a nested subnet tree.


By default, running `netvis` performs full discovery, enrichment, and tree rendering. Each stage can also be accessed individually via flags as tab-separated text (`TSV`), keeping it composable with standard Unix tools.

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
- `-n`, `--no-probe` — Do not send TCP probes; use the ARP cache only
- `-r`, `--no-dns` — Skip reverse DNS lookups
- `-m`, `--max MAX` — Skip probing subnets larger than `MAX` addresses (default `1024`)

### Enrichment options
- `-A`, `--no-avahi` — Do not query `avahi-browse` for mDNS hostnames and services
- `-V`, `--no-vendor` — Do not look up MAC vendors in the local IEEE OUI database (flags randomized MACs as `(random-mac)`)
- `-P`, `--no-ports` — Do not probe the 23 common TCP ports or grab SSH/VNC/HTTP/TLS banners
- `-E`, `--no-enrich` — Skip all enrichment (equivalent to `-A -V -P`)

### Display / info
- `-a`, `--ascii` — Use ASCII characters instead of Unicode box drawing
- `-v`, `--version` — Print version and exit
- `-h`, `--help` — Show help and exit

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

### From GitHub Releases
Download the latest `netvis-v*-linux-x86_64.tar.gz` (and optional `.sha256` checksum) from [Releases](https://github.com/ejunior/netvis/releases), verify, extract, and copy `bin/netvis` and `share/man/man1/netvis.1` to `/usr/local`:

```sh
sha256sum -c netvis-v1.1.0-linux-x86_64.tar.gz.sha256
tar -xzf netvis-v1.1.0-linux-x86_64.tar.gz
sudo cp netvis-v1.1.0-linux-x86_64/bin/netvis /usr/local/bin/
sudo cp netvis-v1.1.0-linux-x86_64/share/man/man1/netvis.1 /usr/local/share/man/man1/
```

### From source
Requirements: Linux, a C23 compiler (GCC 14+ or Clang 18+ supporting `-std=gnu23`), and `make`. No external libraries are needed.

```sh
make
sudo make install   # installs netvis and man/netvis.1 to /usr/local by default (override with PREFIX=...)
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
