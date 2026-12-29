/* netvis-scan: stdin "iface kind cidr addr" -> stdout "iface kind cidr ip mac host self"
 * Probes each host with a non-blocking TCP connect (no root needed) to trigger ARP,
 * then reads /proc/net/arp. Flags: -n no probing, -r no reverse DNS, -m MAX hosts (1024) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <stdint.h>
#include <poll.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define BATCH 800
#define MAXHOSTS 4096
static struct { uint32_t ip; char mac[24]; } hosts[MAXHOSTS];
static int nh;
static void add_host(uint32_t ip, const char *mac) {
    for (int i = 0; i < nh; i++)
        if (hosts[i].ip == ip) { if (!strcmp(hosts[i].mac, "-")) snprintf(hosts[i].mac, 24, "%.17s", mac); return; }
    if (nh < MAXHOSTS) { hosts[nh].ip = ip; snprintf(hosts[nh++].mac, 24, "%.17s", mac); }
}
static void iface_mac(const char *iface, char *out, size_t n) {
    snprintf(out, n, "-");
    char path[128];
    snprintf(path, sizeof path, "/sys/class/net/%.31s/type", iface);
    FILE *f = fopen(path, "r");
    if (!f) return;
    int type = 0;
    int ok = (fscanf(f, "%d", &type) == 1 && type == 1);
    fclose(f);
    if (!ok) return;
    snprintf(path, sizeof path, "/sys/class/net/%.31s/address", iface);
    f = fopen(path, "r");
    if (!f) return;
    char buf[64];
    if (fgets(buf, sizeof buf, f)) {
        buf[strcspn(buf, "\r\n")] = 0;
        if (buf[0] && strcmp(buf, "00:00:00:00:00:00")) snprintf(out, n, "%.17s", buf);
    }
    fclose(f);
}
static long now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }

/* A host is "up" if a TCP connect to 80, 443, or 22 is accepted or refused (it answered). */
static void flush_batch(struct pollfd *pf, uint32_t *ips, int *np) {
    int n = *np;
    if (!n) return;
    long end = now_ms() + 1200; int left = n;
    while (left > 0) {
        long w = end - now_ms(); if (w <= 0) break;
        if (poll(pf, n, (int)w) <= 0) break;
        for (int i = 0; i < n; i++) {
            if (pf[i].fd < 0 || !(pf[i].revents & (POLLOUT | POLLERR | POLLHUP))) continue;
            int err = 0; socklen_t l = sizeof err;
            getsockopt(pf[i].fd, SOL_SOCKET, SO_ERROR, &err, &l);
            if (err == 0 || err == ECONNREFUSED) add_host(ips[i], "-");
            close(pf[i].fd); pf[i].fd = -1; left--;
        }
    }
    for (int i = 0; i < n; i++) if (pf[i].fd >= 0) close(pf[i].fd);
    *np = 0;
}
static void probe(uint32_t net, uint32_t mask, uint32_t self) {
    static const uint16_t P[] = { 80, 443, 22 };
    struct pollfd pf[BATCH]; uint32_t ips[BATCH]; int n = 0;
    uint32_t first = net + 1, last = (net | ~mask) - 1;
    if (mask == 0xffffffffu) first = last = net;
    for (uint32_t h = first; h <= last; h++) {
        if (h != self) {
            for (size_t p = 0; p < sizeof P / sizeof P[0]; p++) {
                int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
                if (s >= 0) {
                    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(P[p]), .sin_addr.s_addr = htonl(h) };
                    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0 || errno == ECONNREFUSED) { add_host(h, "-"); close(s); }
                    else if (errno == EINPROGRESS) {
                        pf[n].fd = s; pf[n].events = POLLOUT; ips[n++] = h;
                        if (n == BATCH) flush_batch(pf, ips, &n);
                    } else close(s);
                }
            }
        }
        if (h == 0xffffffffu) break;
    }
    flush_batch(pf, ips, &n);
}

int main(int argc, char **argv) {
    int nop = 0, nodns = 0; long max = 1024, c;
    while ((c = getopt(argc, argv, "nrm:")) != -1) {
        if (c == 'n') nop = 1; else if (c == 'r') nodns = 1; else if (c == 'm') max = atol(optarg);
        else { fprintf(stderr, "usage: netvis-scan [-n] [-r] [-m MAX]\n"); return 2; }
    }
    struct rlimit rl;
    if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur < 4096) {
        rl.rlim_cur = rl.rlim_max < 4096 ? rl.rlim_max : 4096;
        setrlimit(RLIMIT_NOFILE, &rl);
    }

    struct row { char iface[32], kind[8], cidr[40], addr[16]; uint32_t net, mask, self; } rows[256];
    int nr = 0; char line[512];
    while (nr < 256 && fgets(line, sizeof line, stdin)) {
        struct row *r = &rows[nr];
        if (sscanf(line, "%31[^\t]\t%7[^\t]\t%39[^\t]\t%15s", r->iface, r->kind, r->cidr, r->addr) != 4) continue;
        char ip[16]; int plen;
        if (sscanf(r->cidr, "%15[^/]/%d", ip, &plen) != 2 || plen < 0 || plen > 32) continue;
        struct in_addr a;
        inet_pton(AF_INET, ip, &a); r->net = ntohl(a.s_addr);
        inet_pton(AF_INET, r->addr, &a); r->self = ntohl(a.s_addr);
        r->mask = plen ? 0xffffffffu << (32 - plen) : 0;
        nr++;
    }
    for (int i = 0; i < nr; i++) {
        struct row *r = &rows[i];
        nh = 0;
        if (!strcmp(r->kind, "none")) {
            printf("%s\t%s\t%s\t-\t-\t-\t-\n", r->iface, r->kind, r->cidr); continue;
        }
        if (r->self && (r->self & r->mask) == r->net) {
            char smac[24];
            iface_mac(r->iface, smac, sizeof smac);
            add_host(r->self, smac);
        }
        if (!nop) {
            if ((uint64_t)(~r->mask) + 1 > (uint64_t)max)
                fprintf(stderr, "netvis-scan: %s too large, skipping sweep\n", r->cidr);
            else probe(r->net, r->mask, r->self);
        }
        FILE *f = fopen("/proc/net/arp", "r");
        if (f) {
            char l[256], ips[64], hw[64], mac[64], mk[64], dev[64]; unsigned fl;
            if (fgets(l, sizeof l, f))
                while (fgets(l, sizeof l, f)) {
                    if (sscanf(l, "%63s %63s %x %63s %63s %63s", ips, hw, &fl, mac, mk, dev) != 6) continue;
                    struct in_addr a;
                    if (!(fl & 2) || strcmp(dev, r->iface) || inet_pton(AF_INET, ips, &a) != 1) continue;
                    uint32_t h = ntohl(a.s_addr);
                    if ((h & r->mask) != r->net) continue;
                    add_host(h, mac);
                }
            fclose(f);
        }
        for (int k = 0; k < nh; k++) {
            struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(hosts[k].ip) };
            char ips[16], name[NI_MAXHOST] = "-";
            inet_ntop(AF_INET, &sa.sin_addr, ips, sizeof ips);
            if (!nodns) {
                char tmp[NI_MAXHOST];
                if (!getnameinfo((struct sockaddr *)&sa, sizeof sa, tmp, sizeof tmp, 0, 0, NI_NAMEREQD)) strcpy(name, tmp);
            }
            printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r->iface, r->kind, r->cidr, ips, hosts[k].mac, name, hosts[k].ip == r->self ? "self" : "-");
        }
        if (!nh) printf("%s\t%s\t%s\t-\t-\t-\t-\n", r->iface, r->kind, r->cidr);
    }
    return 0;
}
