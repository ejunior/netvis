#ifndef NETVIS_H
#define NETVIS_H

#include <stdint.h>

#ifndef NETVIS_VERSION
#define NETVIS_VERSION "1.0.1-alpha"
#endif

#define NV_MAX_SUBS  1024
#define NV_MAX_HOSTS 65536

enum nv_mode {
    NV_MODE_FULL = 0,
    NV_MODE_IFACES,
    NV_MODE_SCAN,
    NV_MODE_ENRICH,
    NV_MODE_TREE
};

struct nv_opts {
    enum nv_mode mode;
    int no_probe;   /* -n */
    int no_dns;     /* -r */
    long max_hosts; /* -m (default 1024) */
    int no_avahi;   /* -A */
    int no_vendor;  /* -V */
    int no_ports;   /* -P */
    int ascii;      /* -a */
};

struct nv_subnet {
    char iface[32];
    char kind[8];   /* "lan", "vpn", "none" */
    uint32_t net;
    int plen;
    uint32_t self;  /* local IPv4 on iface, or 0 */
};

struct nv_host {
    int sub;        /* index in nv_subnet[] */
    uint32_t ip;
    char mac[24];
    char name[256];
    char vendor[128];
    char svc[512];
    int self;
};

const char *nv_ipstr(uint32_t h, char buf[16]);

/* ifaces.c: returns subnet count, -1 on system error, -2 on bad CIDR */
int nv_ifaces(int ncidrs, char **cidrs, struct nv_subnet *out, int max);
void nv_print_ifaces(const struct nv_subnet *subs, int nsubs);

/* scan.c */
int nv_scan(const struct nv_subnet *subs, int nsubs, const struct nv_opts *opt,
            struct nv_host *out, int max);
void nv_print_hosts(const struct nv_subnet *subs, int nsubs,
                    const struct nv_host *hosts, int nhosts, int enriched);

/* enrich.c */
void nv_enrich(struct nv_host *hosts, int nhosts, const struct nv_opts *opt);

/* tree.c */
void nv_tree(const struct nv_subnet *subs, int nsubs,
             struct nv_host *hosts, int nhosts, const struct nv_opts *opt);
int nv_tree_stdin(const struct nv_opts *opt);

#endif
