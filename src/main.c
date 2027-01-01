#include "netvis.h"

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void print_usage(FILE *out) {
    fputs(
        "Usage: netvis [OPTIONS] [CIDR...]\n"
        "\n"
        "Show a tree of local LAN and VPN nodes grouped by nested subnets.\n"
        "With no mode flag, runs full discovery, enrichment, and displays a tree on\n"
        "a terminal or 9-column TSV when piped.\n"
        "\n"
        "Modes (mutually exclusive):\n"
        "  -i, --ifaces      List interface/VPN route subnets (or classify CIDRs)\n"
        "                    TSV (4 cols): iface kind cidr addr\n"
        "  -s, --scan        Discover hosts without enrichment\n"
        "                    TSV (7 cols): iface kind cidr ip mac host self\n"
        "  -e, --enrich      Discover hosts and enrich them\n"
        "                    TSV (9 cols): iface kind cidr ip mac host self vendor services\n"
        "  -t, --tree        Read TSV (7 or 9 columns) from stdin and render tree\n"
        "\n"
        "Scan options:\n"
        "  -n, --no-probe    Passive mode: no network traffic (ARP, /etc/hosts, OUI only)\n"
        "  -r, --no-dns      Skip reverse DNS lookups\n"
        "  -m, --max MAX     Skip probing subnets larger than MAX addresses (default 1024)\n"
        "\n"
        "Enrichment options:\n"
        "  -A, --no-avahi    Do not query Avahi/mDNS\n"
        "  -V, --no-vendor   Do not look up MAC vendors (OUI)\n"
        "  -P, --no-ports    Do not probe TCP ports or grab banners\n"
        "  -E, --no-enrich   Skip all enrichment (equivalent to -A -V -P)\n"
        "\n"
        "Display / info:\n"
        "  -a, --ascii       Use ASCII characters instead of Unicode box drawing\n"
        "      --screen      Force terminal tree format even when output is piped\n"
        "  -v, --version     Print version and exit\n"
        "  -h, --help        Show this help and exit\n"
        "\n",
        out);
    fputs(
        "Columns / data sources:\n"
        "  iface       getifaddrs(3) (active IPv4 interfaces) and /proc/net/route\n"
        "              (VPN routes or longest-prefix CIDR match; '-' if no route)\n"
        "  kind        'vpn' (IFF_POINTOPOINT or VPN iface prefix), 'lan', or 'none'\n"
        "  cidr        Subnet from getifaddrs(3), /proc/net/route (VPN), or CLI args\n"
        "  addr        (-i) Local IPv4 on iface from getifaddrs(3) ('0.0.0.0' if none)\n"
        "  ip          (-s/-e) Local IP, TCP probes (80/443/22), and /proc/net/arp\n"
        "  mac         (-s/-e) /sys/class/net/<iface>/address (self, L2) or /proc/net/arp\n"
        "  host        (-s/-e) /etc/hosts, bounded reverse DNS (PTR), then mDNS (-e)\n"
        "  self        (-s/-e) 'self' if ip matches local iface addr, else '-'\n"
        "  vendor      (-e) Single-pass IEEE OUI lookup (oui.txt) or '(random-mac)'\n"
        "  services    (-e) avahi-browse (mDNS) + 23 TCP ports & SSH/VNC/HTTP/TLS banners\n"
        "\n"
        "Examples:\n"
        "  netvis                                  Full LAN/VPN tree (default)\n"
        "  netvis -a 10.8.0.0/24                   Check CIDR with ASCII tree\n"
        "  netvis -e | awk -F'\\t' '$2==\"vpn\"' | netvis -t\n"
        "                                          Filter VPN hosts and render tree\n"
        "  netvis -i                               List interface and VPN routes\n",
        out);
}

static bool select_mode(struct nv_opts *opts, enum nv_mode mode) {
    if (opts->mode != NV_MODE_FULL && opts->mode != mode) {
        fprintf(stderr, "netvis: choose only one mode (-i, -s, -e, -t)\n");
        return false;
    }
    opts->mode = mode;
    return true;
}

static bool parse_max_hosts(const char *arg, long *out) {
    char *end = nullptr;
    long value = strtol(arg, &end, 10);
    if (!arg[0] || *end != '\0' || value < 0) {
        fprintf(stderr, "netvis: invalid --max value '%s'\n", arg);
        return false;
    }
    *out = value;
    return true;
}

/* Returns: 0 to continue execution, 1 to exit cleanly (-h/-v), -1 on error. */
static int parse_args(int argc, char **argv, struct nv_opts *opts, int *first_cidr_idx) {
    enum { OPT_SCREEN = 256 };
    static const struct option long_opts[] = {
        { "ifaces",    no_argument,       nullptr, 'i' },
        { "scan",      no_argument,       nullptr, 's' },
        { "enrich",    no_argument,       nullptr, 'e' },
        { "tree",      no_argument,       nullptr, 't' },
        { "no-probe",  no_argument,       nullptr, 'n' },
        { "no-dns",    no_argument,       nullptr, 'r' },
        { "max",       required_argument, nullptr, 'm' },
        { "no-avahi",  no_argument,       nullptr, 'A' },
        { "no-vendor", no_argument,       nullptr, 'V' },
        { "no-ports",  no_argument,       nullptr, 'P' },
        { "no-enrich", no_argument,       nullptr, 'E' },
        { "ascii",     no_argument,       nullptr, 'a' },
        { "screen",    no_argument,       nullptr, OPT_SCREEN },
        { "version",   no_argument,       nullptr, 'v' },
        { "help",      no_argument,       nullptr, 'h' },
        { nullptr,     0,                 nullptr,  0  },
    };

    int ch;
    while ((ch = getopt_long(argc, argv, "isetnrm:AVPEavh", long_opts, nullptr)) != -1) {
        switch (ch) {
        case 'i':
            if (!select_mode(opts, NV_MODE_IFACES)) return -1;
            break;
        case 's':
            if (!select_mode(opts, NV_MODE_SCAN)) return -1;
            break;
        case 'e':
            if (!select_mode(opts, NV_MODE_ENRICH)) return -1;
            break;
        case 't':
            if (!select_mode(opts, NV_MODE_TREE)) return -1;
            break;
        case 'n':
            opts->no_probe = true;
            break;
        case 'r':
            opts->no_dns = true;
            break;
        case 'm':
            if (!parse_max_hosts(optarg, &opts->max_hosts)) return -1;
            break;
        case 'A':
            opts->no_avahi = true;
            break;
        case 'V':
            opts->no_vendor = true;
            break;
        case 'P':
            opts->no_ports = true;
            break;
        case 'E':
            opts->no_avahi = true;
            opts->no_vendor = true;
            opts->no_ports = true;
            break;
        case 'a':
            opts->ascii = true;
            break;
        case OPT_SCREEN:
            opts->screen = true;
            break;
        case 'v':
            printf("netvis %s\n", NETVIS_VERSION);
            return 1;
        case 'h':
            print_usage(stdout);
            return 1;
        default:
            print_usage(stderr);
            return -1;
        }
    }

    *first_cidr_idx = optind;
    return 0;
}

int main(int argc, char **argv) {
    struct nv_opts opts = {
        .mode = NV_MODE_FULL,
        .max_hosts = NV_DEFAULT_MAX_HOSTS,
    };

    int first_cidr = argc;
    int parse_rc = parse_args(argc, argv, &opts, &first_cidr);
    if (parse_rc != 0)
        return parse_rc > 0 ? 0 : 2;

    if (opts.mode == NV_MODE_TREE)
        return nv_tree_stdin(&opts);

    struct nv_subnet *subs = calloc((size_t)NV_MAX_SUBS, sizeof *subs);
    if (subs == nullptr) {
        perror("netvis: calloc");
        return 1;
    }

    int sub_count = nv_ifaces(argc - first_cidr, argv + first_cidr, subs, NV_MAX_SUBS);
    if (sub_count < 0) {
        free(subs);
        return sub_count == -2 ? 2 : 1;
    }

    if (opts.mode == NV_MODE_IFACES) {
        nv_print_ifaces(subs, sub_count);
        free(subs);
        return 0;
    }

    struct nv_host *hosts = calloc((size_t)NV_MAX_HOSTS, sizeof *hosts);
    if (hosts == nullptr) {
        perror("netvis: calloc");
        free(subs);
        return 1;
    }

    nv_progress_start();
    int host_count = nv_scan(subs, sub_count, &opts, hosts, NV_MAX_HOSTS);
    if (opts.mode == NV_MODE_SCAN) {
        nv_progress_stop();
        nv_print_hosts(subs, sub_count, hosts, host_count, false);
        free(hosts);
        free(subs);
        return 0;
    }

    bool run_enrich = !opts.no_vendor || (!opts.no_probe && (!opts.no_avahi || !opts.no_ports));
    if (run_enrich)
        nv_enrich(hosts, host_count, &opts);

    nv_progress_stop();
    if (opts.mode == NV_MODE_ENRICH ||
        (opts.mode == NV_MODE_FULL && !opts.screen && !isatty(STDOUT_FILENO))) {
        nv_print_hosts(subs, sub_count, hosts, host_count, true);
    } else {
        nv_tree(subs, sub_count, hosts, host_count, &opts);
    }

    free(hosts);
    free(subs);
    return 0;
}
