/* netvis-tree: stdin netvis-scan TSV -> tree: kind > subnet (nested by containment) > hosts. -a for ASCII */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#define MAXH 65536
#define MAXS 1024
struct host { uint32_t sub; uint32_t ip; char mac[24], name[256], vendor[128], svc[512]; int self; };
struct sub { char kind[8], iface[32]; uint32_t net; int plen; };
static struct host H[MAXH]; static int nh;
static struct sub S[MAXS]; static int ns;
static const char *T = "├── ", *L = "└── ", *E = "│   ", *B = "    ";

static int contains(int a, int b) { /* S[a] strictly contains S[b] */
    return !strcmp(S[a].kind, S[b].kind) && S[a].plen < S[b].plen &&
           (S[b].net & (S[a].plen ? 0xffffffffu << (32 - S[a].plen) : 0)) == S[a].net;
}
static int cmp_sub(const void *x, const void *y) {
    const struct sub *a = x, *b = y; int k = strcmp(a->kind, b->kind);
    if (k) return k;
    return a->net != b->net ? (a->net < b->net ? -1 : 1) : a->plen - b->plen;
}
static int cmp_host(const void *x, const void *y) {
    const struct host *a = x, *b = y;
    if (a->sub != b->sub) return a->sub < b->sub ? -1 : 1;
    return a->ip < b->ip ? -1 : a->ip > b->ip;
}
static const char *ipstr(uint32_t h, char *buf) { struct in_addr a = { htonl(h) }; return inet_ntop(AF_INET, &a, buf, 16); }

static void walk(int parent, const char *kind, const char *prefix) {
    int kids[MAXS], nk = 0;
    for (int i = 0; i < ns; i++) {
        if (strcmp(S[i].kind, kind)) continue;
        if (parent >= 0 ? !contains(parent, i) : 0) continue;
        int direct = 1;                       /* no other subnet sits between parent and i */
        for (int j = 0; j < ns && direct; j++)
            if (j != i && contains(j, i) && (parent < 0 || contains(parent, j))) direct = 0;
        if (direct) kids[nk++] = i;
    }
    for (int k = 0; k < nk; k++) {
        int i = kids[k], last = k == nk - 1; char buf[16], p[512];
        int hs[1024], nhs = 0, inner = 0;
        for (int h = 0; h < nh; h++) if (H[h].sub == (uint32_t)i && nhs < 1024) hs[nhs++] = h;
        for (int j = 0; j < ns; j++) if (contains(i, j)) inner = 1;
        int none = !strcmp(kind, "none");
        uint64_t size = 1ULL << (32 - S[i].plen);
        printf("%s%s%s/%d  [%s]  %llu addrs", prefix, last ? L : T, ipstr(S[i].net, buf), S[i].plen,
               S[i].iface, (unsigned long long)size);
        if (none) printf("  NOT CONNECTED (no route)");
        else if (nhs > 0) printf("  %d up", nhs);
        else if (!inner) printf("  no hosts seen");
        printf("\n");
        snprintf(p, sizeof p, "%s%s", prefix, last ? B : E);
        for (int h = 0; h < nhs; h++) {
            struct host *x = &H[hs[h]];
            printf("%s%s%s  %s  %s", p, (h == nhs - 1 && !inner) ? L : T, ipstr(x->ip, buf), x->mac, x->name);
            if (strcmp(x->vendor, "-")) printf("  [%s]", x->vendor);
            if (strcmp(x->svc, "-")) printf("  {%s}", x->svc);
            printf("%s\n", x->self ? "  (this host)" : "");
        }
        if (inner) walk(i, kind, p);
    }
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-a")) { T = "|-- "; L = "`-- "; E = "|   "; }
        else { fprintf(stderr, "usage: netvis-tree [-a]\n"); return 2; }
    }
    char line[2048];
    while (fgets(line, sizeof line, stdin)) {
        char iface[32], kind[8], cidr[40], ip[16], mac[24], name[256], self[8], net[16]; int plen;
        char vendor[128] = "-", svc[512] = "-";
        line[strcspn(line, "\n")] = 0;
        int nf = sscanf(line, "%31[^\t]\t%7[^\t]\t%39[^\t]\t%15[^\t]\t%23[^\t]\t%255[^\t]\t%7[^\t]\t%127[^\t]\t%511[^\t]", iface, kind, cidr, ip, mac, name, self, vendor, svc);
        if (nf < 7) continue;
        if (sscanf(cidr, "%15[^/]/%d", net, &plen) != 2 || plen < 0 || plen > 32) continue;
        struct in_addr a; inet_pton(AF_INET, net, &a);
        int si = -1;
        for (int i = 0; i < ns; i++)
            if (!strcmp(S[i].kind, kind) && S[i].net == ntohl(a.s_addr) && S[i].plen == plen) si = i;
        if (si < 0 && ns < MAXS) {
            si = ns++; snprintf(S[si].kind, 8, "%s", kind); snprintf(S[si].iface, 32, "%s", iface);
            S[si].net = ntohl(a.s_addr); S[si].plen = plen;
        }
        if (si < 0 || nh >= MAXH) continue;
        if (!strcmp(ip, "-")) continue;   /* subnet with no hosts / unreachable */
        inet_pton(AF_INET, ip, &a);
        struct host *h = &H[nh++];
        h->sub = si; h->ip = ntohl(a.s_addr); h->self = !strcmp(self, "self");
        snprintf(h->mac, 24, "%s", mac); snprintf(h->name, 256, "%s", name);
        snprintf(h->vendor, 128, "%s", vendor); snprintf(h->svc, 512, "%s", svc);
    }
    /* keep subnet indices stable: sort hosts only */
    qsort(H, nh, sizeof *H, cmp_host);
    (void)cmp_sub;
    printf("network\n");
    const char *kinds[] = { "lan", "vpn", "none" }, *labels[] = { "LAN", "VPN", "UNREACHABLE" };
    int used[3] = {0, 0, 0}, nu = 0;
    for (int k = 0; k < 3; k++) for (int i = 0; i < ns; i++) if (!strcmp(S[i].kind, kinds[k])) used[k] = 1;
    for (int k = 0; k < 3; k++) nu += used[k];
    for (int k = 0, shown = 0; k < 3; k++) {
        if (!used[k]) continue;
        int last = ++shown == nu; char p[8];
        printf("%s%s\n", last ? L : T, labels[k]);
        snprintf(p, sizeof p, "%s", last ? B : E);
        walk(-1, kinds[k], p);
    }
    return 0;
}
