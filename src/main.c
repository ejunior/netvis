#include "netvis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void usage(FILE *out) {
    fprintf(out,
        "Usage: netvis [OPTIONS] [CIDR...]\n"
        "\n"
        "Show a tree of local LAN and VPN nodes grouped by nested subnets.\n"
        "With no mode flag, runs full discovery, enrichment, and tree display.\n"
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
        "  -n, --no-probe    Do not send TCP probes; use ARP table only\n"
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
        "  -v, --version     Print version and exit\n"
        "  -h, --help        Show this help and exit\n"
        "\n"
        "Examples:\n"
        "  netvis                                  Full LAN/VPN tree (default)\n"
        "  netvis -a 10.8.0.0/24                   Check CIDR with ASCII tree\n"
        "  netvis -e | awk -F'\\t' '$2==\"vpn\"' | netvis -t\n"
        "                                          Filter VPN hosts and render tree\n"
        "  netvis -i                               List interface and VPN routes\n");
}

static int set_mode(struct nv_opts *opt, enum nv_mode m) {
    if (opt->mode != NV_MODE_FULL && opt->mode != m) {
        fprintf(stderr, "netvis: choose only one mode (-i, -s, -e, -t)\n");
        return -1;
    }
    opt->mode = m;
    return 0;
}

int main(int argc, char **argv) {
    struct nv_opts opt = {
        .mode = NV_MODE_FULL,
        .max_hosts = 1024,
    };

    static const struct option long_opts[] = {
        { "ifaces",    no_argument,       NULL, 'i' },
        { "scan",      no_argument,       NULL, 's' },
        { "enrich",    no_argument,       NULL, 'e' },
        { "tree",      no_argument,       NULL, 't' },
        { "no-probe",  no_argument,       NULL, 'n' },
        { "no-dns",    no_argument,       NULL, 'r' },
        { "max",       required_argument, NULL, 'm' },
        { "no-avahi",  no_argument,       NULL, 'A' },
        { "no-vendor", no_argument,       NULL, 'V' },
        { "no-ports",  no_argument,       NULL, 'P' },
        { "no-enrich", no_argument,       NULL, 'E' },
        { "ascii",     no_argument,       NULL, 'a' },
        { "version",   no_argument,       NULL, 'v' },
        { "help",      no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "isetnrm:AVPEavh", long_opts, NULL)) != -1) {
        switch (c) {
        case 'i': if (set_mode(&opt, NV_MODE_IFACES)) return 2; break;
        case 's': if (set_mode(&opt, NV_MODE_SCAN))   return 2; break;
        case 'e': if (set_mode(&opt, NV_MODE_ENRICH)) return 2; break;
        case 't': if (set_mode(&opt, NV_MODE_TREE))   return 2; break;
        case 'n': opt.no_probe = 1; break;
        case 'r': opt.no_dns = 1; break;
        case 'm': {
            char *end = NULL;
            long v = strtol(optarg, &end, 10);
            if (!optarg[0] || *end != '\0' || v < 0) {
                fprintf(stderr, "netvis: invalid --max value '%s'\n", optarg);
                return 2;
            }
            opt.max_hosts = v;
            break;
        }
        case 'A': opt.no_avahi = 1; break;
        case 'V': opt.no_vendor = 1; break;
        case 'P': opt.no_ports = 1; break;
        case 'E': opt.no_avahi = opt.no_vendor = opt.no_ports = 1; break;
        case 'a': opt.ascii = 1; break;
        case 'v': printf("netvis %s\n", NETVIS_VERSION); return 0;
        case 'h': usage(stdout); return 0;
        default:  usage(stderr); return 2;
        }
    }

    if (opt.mode == NV_MODE_TREE)
        return nv_tree_stdin(&opt);

    struct nv_subnet *subs = calloc(NV_MAX_SUBS, sizeof *subs);
    if (!subs) {
        perror("netvis: calloc");
        return 1;
    }

    int nsubs = nv_ifaces(argc - optind, argv + optind, subs, NV_MAX_SUBS);
    if (nsubs < 0) {
        free(subs);
        return nsubs == -2 ? 2 : 1;
    }

    if (opt.mode == NV_MODE_IFACES) {
        nv_print_ifaces(subs, nsubs);
        free(subs);
        return 0;
    }

    struct nv_host *hosts = calloc(NV_MAX_HOSTS, sizeof *hosts);
    if (!hosts) {
        perror("netvis: calloc");
        free(subs);
        return 1;
    }

    int nhosts = nv_scan(subs, nsubs, &opt, hosts, NV_MAX_HOSTS);
    if (opt.mode == NV_MODE_SCAN) {
        nv_print_hosts(subs, nsubs, hosts, nhosts, 0);
        free(hosts);
        free(subs);
        return 0;
    }

    if (!(opt.no_avahi && opt.no_vendor && opt.no_ports))
        nv_enrich(hosts, nhosts, &opt);

    if (opt.mode == NV_MODE_ENRICH) {
        nv_print_hosts(subs, nsubs, hosts, nhosts, 1);
        free(hosts);
        free(subs);
        return 0;
    }

    nv_tree(subs, nsubs, hosts, nhosts, &opt);
    free(hosts);
    free(subs);
    return 0;
}
