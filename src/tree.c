#include "netvis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

static const char *T_MID = "├── ";
static const char *T_END = "└── ";
static const char *T_BAR = "│   ";
static const char *T_SPC = "    ";

static int contains(const struct nv_subnet *S, int a, int b) {
    return !strcmp(S[a].kind, S[b].kind) && S[a].plen < S[b].plen &&
           (S[b].net & (S[a].plen ? 0xffffffffu << (32 - S[a].plen) : 0)) == S[a].net;
}

static int cmp_host(const void *x, const void *y) {
    const struct nv_host *a = x, *b = y;
    if (a->sub != b->sub) return a->sub < b->sub ? -1 : 1;
    return a->ip < b->ip ? -1 : a->ip > b->ip;
}

static void walk(const struct nv_subnet *S, int ns,
                 const struct nv_host *H, int nh,
                 int parent, const char *kind, const char *prefix) {
    int kids[NV_MAX_SUBS], nk = 0;
    for (int i = 0; i < ns; i++) {
        if (strcmp(S[i].kind, kind)) continue;
        if (parent >= 0 && !contains(S, parent, i)) continue;
        int direct = 1;
        for (int j = 0; j < ns && direct; j++)
            if (j != i && contains(S, j, i) && (parent < 0 || contains(S, parent, j)))
                direct = 0;
        if (direct && nk < NV_MAX_SUBS) kids[nk++] = i;
    }

    for (int k = 0; k < nk; k++) {
        int i = kids[k];
        int last = (k == nk - 1);
        char buf[16], p[512];
        int hs[1024], nhs = 0, inner = 0;

        for (int h = 0; h < nh; h++)
            if (H[h].sub == i && nhs < 1024) hs[nhs++] = h;
        for (int j = 0; j < ns; j++)
            if (contains(S, i, j)) inner = 1;

        int none = !strcmp(kind, "none");
        uint64_t size = 1ULL << (32 - S[i].plen);
        printf("%s%s%s/%d  [%s]  %llu addrs",
               prefix, last ? T_END : T_MID,
               nv_ipstr(S[i].net, buf), S[i].plen,
               S[i].iface, (unsigned long long)size);
        if (none) printf("  NOT CONNECTED (no route)");
        else if (nhs > 0) printf("  %d up", nhs);
        else if (!inner) printf("  no hosts seen");
        putchar('\n');

        snprintf(p, sizeof p, "%s%s", prefix, last ? T_SPC : T_BAR);
        for (int h = 0; h < nhs; h++) {
            const struct nv_host *x = &H[hs[h]];
            printf("%s%s%s  %s  %s",
                   p, (h == nhs - 1 && !inner) ? T_END : T_MID,
                   nv_ipstr(x->ip, buf), x->mac, x->name);
            if (x->vendor[0] && strcmp(x->vendor, "-"))
                printf("  [%s]", x->vendor);
            if (x->svc[0] && strcmp(x->svc, "-"))
                printf("  {%s}", x->svc);
            printf("%s\n", x->self ? "  (this host)" : "");
        }
        if (inner) walk(S, ns, H, nh, i, kind, p);
    }
}

void nv_tree(const struct nv_subnet *subs, int nsubs,
             struct nv_host *hosts, int nhosts, const struct nv_opts *opt) {
    if (opt->ascii) {
        T_MID = "|-- ";
        T_END = "`-- ";
        T_BAR = "|   ";
    } else {
        T_MID = "├── ";
        T_END = "└── ";
        T_BAR = "│   ";
    }

    if (nhosts > 1)
        qsort(hosts, (size_t)nhosts, sizeof *hosts, cmp_host);

    puts("network");
    static const char *kinds[]  = { "lan", "vpn", "none" };
    static const char *labels[] = { "LAN", "VPN", "UNREACHABLE" };
    int used[3] = { 0, 0, 0 }, nu = 0;
    for (int k = 0; k < 3; k++)
        for (int i = 0; i < nsubs; i++)
            if (!strcmp(subs[i].kind, kinds[k])) used[k] = 1;
    for (int k = 0; k < 3; k++) nu += used[k];

    for (int k = 0, shown = 0; k < 3; k++) {
        if (!used[k]) continue;
        int last = (++shown == nu);
        printf("%s%s\n", last ? T_END : T_MID, labels[k]);
        walk(subs, nsubs, hosts, nhosts, -1, kinds[k], last ? T_SPC : T_BAR);
    }
}

int nv_tree_stdin(const struct nv_opts *opt) {
    struct nv_subnet *subs = calloc(NV_MAX_SUBS, sizeof *subs);
    struct nv_host *hosts = calloc(NV_MAX_HOSTS, sizeof *hosts);
    if (!subs || !hosts) {
        perror("netvis: calloc");
        free(subs);
        free(hosts);
        return 1;
    }

    int ns = 0, nh = 0;
    char line[2048];
    while (fgets(line, sizeof line, stdin)) {
        char iface[32], kind[8], cidr[40], ip[16], mac[24], name[256], self[8], net[16];
        char vendor[128] = "-", svc[512] = "-";
        int plen;
        line[strcspn(line, "\n")] = 0;
        int nf = sscanf(line,
                        "%31[^\t]\t%7[^\t]\t%39[^\t]\t%15[^\t]\t%23[^\t]\t%255[^\t]\t%7[^\t]\t%127[^\t]\t%511[^\t]",
                        iface, kind, cidr, ip, mac, name, self, vendor, svc);
        if (nf < 7) continue;
        if (sscanf(cidr, "%15[^/]/%d", net, &plen) != 2 || plen < 0 || plen > 32)
            continue;
        struct in_addr a;
        if (inet_pton(AF_INET, net, &a) != 1) continue;
        uint32_t netv = ntohl(a.s_addr);

        int si = -1;
        for (int i = 0; i < ns; i++) {
            if (!strcmp(subs[i].kind, kind) && subs[i].net == netv && subs[i].plen == plen) {
                si = i;
                break;
            }
        }
        if (si < 0 && ns < NV_MAX_SUBS) {
            si = ns++;
            snprintf(subs[si].kind, sizeof subs[si].kind, "%s", kind);
            snprintf(subs[si].iface, sizeof subs[si].iface, "%s", iface);
            subs[si].net = netv;
            subs[si].plen = plen;
        }
        if (si < 0 || nh >= NV_MAX_HOSTS) continue;
        if (!strcmp(ip, "-")) continue;
        if (inet_pton(AF_INET, ip, &a) != 1) continue;

        struct nv_host *h = &hosts[nh++];
        h->sub = si;
        h->ip = ntohl(a.s_addr);
        h->self = !strcmp(self, "self");
        snprintf(h->mac, sizeof h->mac, "%s", mac);
        snprintf(h->name, sizeof h->name, "%s", name);
        snprintf(h->vendor, sizeof h->vendor, "%s", vendor);
        snprintf(h->svc, sizeof h->svc, "%s", svc);
    }

    nv_tree(subs, ns, hosts, nh, opt);
    free(hosts);
    free(subs);
    return 0;
}
