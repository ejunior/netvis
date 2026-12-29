#include "netvis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <netinet/in.h>

struct ifc { char name[32]; uint32_t addr, mask; unsigned fl; };
struct rt  { char name[32]; uint32_t dest, mask; int plen; };

const char *nv_ipstr(uint32_t h, char buf[16]) {
    struct in_addr a = { .s_addr = htonl(h) };
    return inet_ntop(AF_INET, &a, buf, 16);
}

static int name_vpn(const char *n) {
    static const char *p[] = {
        "tun", "tap", "wg", "tailscale", "ppp", "zt",
        "ipsec", "vti", "nordlynx", "proton", "mullvad", "utun", NULL
    };
    for (int i = 0; p[i]; i++)
        if (!strncmp(n, p[i], strlen(p[i]))) return 1;
    return 0;
}

static const char *kind_of(const struct ifc *ifcs, int ni, const char *name) {
    for (int i = 0; i < ni; i++)
        if (!strcmp(ifcs[i].name, name) && (ifcs[i].fl & IFF_POINTOPOINT))
            return "vpn";
    return name_vpn(name) ? "vpn" : "lan";
}

static uint32_t local_addr(const struct ifc *ifcs, int ni, const char *name) {
    for (int i = 0; i < ni; i++)
        if (!strcmp(ifcs[i].name, name)) return ifcs[i].addr;
    return 0;
}

static int add_sub(struct nv_subnet *out, int *ns, int max,
                   const char *iface, const char *kind,
                   uint32_t net, int plen, uint32_t self) {
    for (int i = 0; i < *ns; i++) {
        if (!strcmp(out[i].kind, kind) && out[i].net == net && out[i].plen == plen &&
            !strcmp(out[i].iface, iface))
            return 0;
    }
    if (*ns >= max) return 0;
    struct nv_subnet *s = &out[(*ns)++];
    snprintf(s->iface, sizeof s->iface, "%s", iface);
    snprintf(s->kind, sizeof s->kind, "%s", kind);
    s->net = net;
    s->plen = plen;
    s->self = self;
    return 1;
}

int nv_ifaces(int ncidrs, char **cidrs, struct nv_subnet *out, int max) {
    struct ifc ifcs[64];
    int ni = 0;
    struct rt rts[512];
    int nr = 0;
    int ns = 0;

    struct ifaddrs *ifa, *i;
    if (getifaddrs(&ifa)) {
        perror("netvis: getifaddrs");
        return -1;
    }
    for (i = ifa; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask || ni == 64)
            continue;
        if ((i->ifa_flags & IFF_LOOPBACK) || !(i->ifa_flags & IFF_UP))
            continue;
        snprintf(ifcs[ni].name, sizeof ifcs[ni].name, "%s", i->ifa_name);
        ifcs[ni].addr = ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
        ifcs[ni].mask = ntohl(((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr);
        ifcs[ni].fl = i->ifa_flags;
        ni++;
    }
    freeifaddrs(ifa);

    FILE *f = fopen("/proc/net/route", "r");
    if (f) {
        char l[256], n[32];
        unsigned d, g, fl, rc, u, m, mk;
        if (fgets(l, sizeof l, f)) {
            while (fgets(l, sizeof l, f) && nr < 512) {
                if (sscanf(l, "%31s %x %x %x %u %u %u %x",
                           n, &d, &g, &fl, &rc, &u, &m, &mk) == 8 && (fl & 1)) {
                    snprintf(rts[nr].name, sizeof rts[nr].name, "%s", n);
                    rts[nr].dest = ntohl(d);
                    rts[nr].mask = ntohl(mk);
                    rts[nr].plen = __builtin_popcount(rts[nr].mask);
                    nr++;
                }
            }
        }
        fclose(f);
    }

    if (ncidrs > 0) {
        for (int k = 0; k < ncidrs; k++) {
            char ip[16];
            int plen;
            struct in_addr a;
            if (sscanf(cidrs[k], "%15[^/]/%d", ip, &plen) != 2 ||
                plen < 0 || plen > 32 || inet_pton(AF_INET, ip, &a) != 1) {
                fprintf(stderr, "netvis: bad CIDR '%s'\n", cidrs[k]);
                return -2;
            }
            uint32_t mask = plen ? 0xffffffffu << (32 - plen) : 0;
            uint32_t net = ntohl(a.s_addr) & mask;
            int best = -1;
            for (int r = 0; r < nr; r++) {
                if ((net & rts[r].mask) == rts[r].dest &&
                    (best < 0 || rts[r].plen > rts[best].plen))
                    best = r;
            }
            if (best < 0)
                add_sub(out, &ns, max, "-", "none", net, plen, 0);
            else
                add_sub(out, &ns, max, rts[best].name, kind_of(ifcs, ni, rts[best].name),
                        net, plen, local_addr(ifcs, ni, rts[best].name));
        }
        return ns;
    }

    for (int k = 0; k < ni; k++) {
        add_sub(out, &ns, max, ifcs[k].name, kind_of(ifcs, ni, ifcs[k].name),
                ifcs[k].addr & ifcs[k].mask, __builtin_popcount(ifcs[k].mask),
                ifcs[k].addr);
    }
    for (int r = 0; r < nr; r++) {
        if (!rts[r].plen || strcmp(kind_of(ifcs, ni, rts[r].name), "vpn"))
            continue;
        add_sub(out, &ns, max, rts[r].name, "vpn",
                rts[r].dest, rts[r].plen, local_addr(ifcs, ni, rts[r].name));
    }
    return ns;
}

void nv_print_ifaces(const struct nv_subnet *subs, int nsubs) {
    char a[16], b[16];
    for (int i = 0; i < nsubs; i++) {
        printf("%s\t%s\t%s/%d\t%s\n",
               subs[i].iface, subs[i].kind,
               nv_ipstr(subs[i].net, a), subs[i].plen,
               nv_ipstr(subs[i].self, b));
    }
}
