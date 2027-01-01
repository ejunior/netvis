# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2027-01-01

### Fixed
- **RFC 3021 `/31` subnet handling:** Added `nv_subnet_host_range()` so TCP liveness probing scans both addresses on `/31` point-to-point links and the single address on `/32` subnets, while keeping overflow protection at `255.255.255.255`.
- **Silent 1,024-host tree truncation:** Removed `MAX_HOSTS_PER_SUBNET` and its fixed stack buffer; `walk_subnets()` now uses binary search (`find_subnet_host_range()`) to iterate each subnet's complete slice of the sorted host array.
- **Cross-interface subnet merging and nesting:** Included interface name (`iface`) comparisons in both `nv_tree_stdin()` deduplication and `subnet_contains()` hierarchy checks so identical or overlapping CIDRs on different interfaces stay separate.
- **Passive mode (`-n` / `--no-probe`) network traffic:** Passive mode now skips TCP liveness sweeps, network UDP PTR DNS queries, Avahi/mDNS queries, and TCP port/banner probes, reading only local sources (ARP cache, local interface MACs, `/etc/hosts` unless `-r`, and the IEEE OUI database unless `-V`/`-E`). Updated `--help`, `man/netvis.1`, and `README.md`.

### Changed
- **Bounded reverse DNS:** Replaced serial blocking `getnameinfo()` lookups with a single-pass `/etc/hosts` loader followed by parallel non-blocking UDP `PTR` queries against up to 3 nameservers from `/etc/resolv.conf` under `1,000 ms` per-batch and `4,000 ms` total deadlines, bounded RFC 1035 compression decoding (`DNS_MAX_JUMPS = 16`), and printable ASCII hostname validation.
- **Bounded Avahi/mDNS subprocess handling:** Switched `spawn_avahi_browse()` / `load_avahi()` to a non-blocking pipe read under a `poll()` deadline (`3,000 ms`) with bounded child reaping (`waitpid(WNOHANG)` → `SIGTERM` with `200 ms` grace → `SIGKILL`).
- **Single-pass IEEE OUI vendor lookup:** Replaced per-host `oui.txt` file scans with `nv_resolve_oui_file()`, which classifies invalid and locally-administered (`(random-mac)`) addresses up front, sorts and deduplicates needed 24-bit OUIs, scans `oui.txt` at most once using `bsearch()`, and exits early once all OUIs are resolved.

### Tests
- Added unit and CLI regression tests covering `/31`/`/32`/`/0` host ranges, subnets exceeding 1,024 hosts (1,500 unit / 1,100 CLI), cross-interface subnet isolation, DNS PTR query/response codec & `/etc/hosts` loading, bounded DNS and Avahi timeouts, single-pass OUI resolution, and passive mode skipping hanging `avahi-browse`.

## [1.2.2] - 2026-12-31

### Added
- XDG-aware `remove` target in `Makefile`.
- Standalone `install.sh` and `remove.sh` scripts for user-local or system-wide installs and tarball installations.

## [1.2.1] - 2026-12-31

### Added
- TTY progress animation during discovery and enrichment.
- XDG user-local default install paths (`~/.local/bin` and `$XDG_DATA_HOME/man/man1`) when running `make install` without root.

### Fixed
- Made piped and `--screen` CLI checks independent of host routes.

## [1.2.0] - 2026-12-31

### Added
- Auto-TSV output when stdout is piped or redirected.
- Tab-separated tree formatting with terminal-width wrapping and column alignment.
- `--screen` flag to force terminal tree output even when piped.
- `arm64` Linux release build in GitHub Actions.

## [1.1.0] - 2026-12-29

### Changed
- Modernized codebase to C23 (`-std=gnu23`).
- Added unit, CLI, ASan/UBSan, Valgrind memcheck, `clang-tidy` lint, and `gprof` profile targets.
- Documented TSV columns and data sources in `--help`.

## [1.0.1-alpha] - 2026-12-29

### Changed
- Refactored `netvis` into a single C11 binary and updated documentation.

## [1.0.0-alpha] - 2026-12-29

### Added
- Initial `netvis` release and GitHub Actions release workflow.
