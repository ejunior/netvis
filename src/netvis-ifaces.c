/* netvis-ifaces: print "iface kind cidr addr" (TSV).
 *   no args : up IPv4 interface subnets plus routes that leave through VPN interfaces
 *   CIDR... : classify the given subnets by routing table (kind lan|vpn, or "none" if no route) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <netinet/in.h>

struct ifc { char name[32]; uint32_t addr, mask; unsigned fl; };
struct rt { char name[32]; uint32_t dest, mask; int plen; };
static struct ifc I[64]; static int ni;
static struct rt R[512]; static int nr;

static int name_vpn(const char *n) {
    static const char *p[] = {"tun","tap","wg","tailscale","ppp","zt","ipsec","vti","nordlynx","proton","mullvad","utun",0};
    for (int i = 0; p[i]; i++) if (!strncmp(n, p[i], strlen(p[i]))) return 1;
    return 0;
}
static const char *kind_of(const char *name) {
    for (int i = 0; i < ni; i++) if (!strcmp(I[i].name, name) && (I[i].fl & IFF_POINTOPOINT)) return "vpn";
    return name_vpn(name) ? "vpn" : "lan";
}
static uint32_t local_addr(const char *name) {
    for (int i = 0; i < ni; i++) if (!strcmp(I[i].name, name)) return I[i].addr;
    return 0;
}
static const char *s(uint32_t h, char *b) { struct in_addr a = { htonl(h) }; return inet_ntop(AF_INET, &a, b, 16); }
static void emit(const char *name, const char *kind, uint32_t net, int plen, uint32_t addr) {
    char a[16], b[16];
    printf("%s\t%s\t%s/%d\t%s\n", name, kind, s(net, a), plen, s(addr, b));
}

int main(int argc, char **argv) {
    struct ifaddrs *ifa, *i;
    if (getifaddrs(&ifa)) { perror("getifaddrs"); return 1; }
    for (i = ifa; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask || ni == 64) continue;
        if ((i->ifa_flags & IFF_LOOPBACK) || !(i->ifa_flags & IFF_UP)) continue;
        snprintf(I[ni].name, 32, "%s", i->ifa_name);
        I[ni].addr = ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
        I[ni].mask = ntohl(((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr);
        I[ni++].fl = i->ifa_flags;
    }
    freeifaddrs(ifa);

    FILE *f = fopen("/proc/net/route", "r");
    if (f) {
        char l[256], n[32]; unsigned d, g, fl, rc, u, m, mk;
        if (fgets(l, sizeof l, f))
            while (fgets(l, sizeof l, f) && nr < 512)
                if (sscanf(l, "%31s %x %x %x %u %u %u %x", n, &d, &g, &fl, &rc, &u, &m, &mk) == 8 && (fl & 1)) {
                    snprintf(R[nr].name, 32, "%s", n);
                    R[nr].dest = ntohl(d); R[nr].mask = ntohl(mk);
                    R[nr].plen = __builtin_popcount(R[nr].mask); nr++;
                }
        fclose(f);
    }

    if (argc > 1) {
        for (int k = 1; k < argc; k++) {
            char ip[16]; int plen; struct in_addr a;
            if (sscanf(argv[k], "%15[^/]/%d", ip, &plen) != 2 || plen < 0 || plen > 32 || inet_pton(AF_INET, ip, &a) != 1) {
                fprintf(stderr, "netvis-ifaces: bad CIDR '%s'\n", argv[k]); return 2;
            }
            uint32_t mask = plen ? 0xffffffffu << (32 - plen) : 0, net = ntohl(a.s_addr) & mask;
            int best = -1;
            for (int r = 0; r < nr; r++)
                if ((net & R[r].mask) == R[r].dest && (best < 0 || R[r].plen > R[best].plen)) best = r;
            if (best < 0) emit("-", "none", net, plen, 0);
            else emit(R[best].name, kind_of(R[best].name), net, plen, local_addr(R[best].name));
        }
        return 0;
    }
    for (int k = 0; k < ni; k++)
        emit(I[k].name, kind_of(I[k].name), I[k].addr & I[k].mask, __builtin_popcount(I[k].mask), I[k].addr);
    for (int r = 0; r < nr; r++) {
        if (!R[r].plen || strcmp(kind_of(R[r].name), "vpn")) continue;
        int dup = 0;
        for (int k = 0; k < ni; k++)
            if (!strcmp(I[k].name, R[r].name) && (I[k].addr & I[k].mask) == R[r].dest && I[k].mask == R[r].mask) dup = 1;
        if (!dup) emit(R[r].name, "vpn", R[r].dest, R[r].plen, local_addr(R[r].name));
    }
    return 0;
}
