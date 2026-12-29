# netvis - Network visualization

Zero-dependency C11 Unix-philosophy CLI pipeline that discovers local LAN and VPN nodes, probes open services and banners without root, and renders them as a nested subnet tree.

Each tool does one job and reads/writes tab-separated text (`TSV`), so they compose cleanly with standard pipes:

```sh
netvis-ifaces [CIDR...] | netvis-scan [-n] [-r] [-m MAX] | netvis-enrich [-A] [-V] [-P] | netvis-tree [-a]
```

Or run the wrapper script:

```sh
./netvis [CIDR...] [-n] [-r] [-m MAX] [-A] [-V] [-P] [-a]
```

## Components

- **`netvis-ifaces`** — Lists active IPv4 interface subnets and automatically includes routes leaving through VPN interfaces from `/proc/net/route`. Outputs `iface kind cidr addr` (`kind` = `lan`, `vpn`, or `none`). With explicit `CIDR...` arguments, classifies those subnets against the routing table instead.
- **`netvis-scan`** — Discovers live hosts using parallel non-blocking TCP connects to ports `22`, `80`, and `443` (no root required), reads `/proc/net/arp` and local interface MACs from `/sys/class/net/<iface>/address`, and performs reverse DNS lookups. Outputs `iface kind cidr ip mac host self`.
- **`netvis-enrich`** — Adds IEEE OUI MAC vendor lookups (flagging locally-administered/randomized MACs), local mDNS hostnames and services via `avahi-browse`, and non-blocking TCP port/banner probing across 23 common ports (SSH/VNC greetings, HTTP `<title>`/`Server`, and TLS leaf certificate CNs). Unavailable sources are skipped.
- **`netvis-tree`** — Renders discovered hosts grouped by `LAN`, `VPN`, and `UNREACHABLE`, nesting subnets by CIDR containment to visualize subnet divisions. Supports Unicode or ASCII (`-a`) box drawing.
- **`netvis`** — Convenience wrapper running the full pipeline.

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

Requirements: Linux, a C11 compiler (e.g. `gcc` or `clang`), and `make`. No external libraries are needed.

Optional runtime enhancements (skipped if missing):
- `avahi-browse` for mDNS hostname and service discovery
- An IEEE OUI database at `/usr/share/ieee-data/oui.txt`, `/var/lib/ieee-data/oui.txt`, or `/usr/share/hwdata/oui.txt`

```sh
make
sudo make install   # installs binaries and man pages to /usr/local by default (override with PREFIX=...)
```

## Documentation

Man pages are included under `man/`:

```sh
man -l man/netvis.1   # before installing
man netvis            # after make install
```

See also: `netvis-ifaces(1)`, `netvis-scan(1)`, `netvis-enrich(1)`, and `netvis-tree(1)`.
