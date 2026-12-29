#include "netvis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define BATCH 800
#define SUB_MAXHOSTS 4096

static struct { uint32_t ip; char mac[24]; } found[SUB_MAXHOSTS];
static int nfound;

static void add_found(uint32_t ip, const char *mac) {
    for (int i = 0; i < nfound; i++) {
        if (found[i].ip == ip) {
            if (!strcmp(found[i].mac, "-"))
                snprintf(found[i].mac, sizeof found[i].mac, "%.17s", mac);
            return;
        }
    }
    if (nfound < SUB_MAXHOSTS) {
        found[nfound].ip = ip;
        snprintf(found[nfound].mac, sizeof found[nfound].mac, "%.17s", mac);
        nfound++;
    }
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
        if (buf[0] && strcmp(buf, "00:00:00:00:00:00"))
            snprintf(out, n, "%.17s", buf);
    }
    fclose(f);
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static void flush_batch(struct pollfd *pf, uint32_t *ips, int *np) {
    int n = *np;
    if (!n) return;
    long end = now_ms() + 1200;
    int left = n;
    while (left > 0) {
        long w = end - now_ms();
        if (w <= 0) break;
        if (poll(pf, (nfds_t)n, (int)w) <= 0) break;
        for (int i = 0; i < n; i++) {
            if (pf[i].fd < 0 || !(pf[i].revents & (POLLOUT | POLLERR | POLLHUP)))
                continue;
            int err = 0;
            socklen_t l = sizeof err;
            getsockopt(pf[i].fd, SOL_SOCKET, SO_ERROR, &err, &l);
            if (err == 0 || err == ECONNREFUSED)
                add_found(ips[i], "-");
            close(pf[i].fd);
            pf[i].fd = -1;
            left--;
        }
    }
    for (int i = 0; i < n; i++)
        if (pf[i].fd >= 0) close(pf[i].fd);
    *np = 0;
}

/* A host is "up" if a TCP connect to 80, 443, or 22 is accepted or refused. */
static void probe_subnet(uint32_t net, uint32_t mask, uint32_t self) {
    static const uint16_t P[] = { 80, 443, 22 };
    struct pollfd pf[BATCH];
    uint32_t ips[BATCH];
    int n = 0;
    uint32_t first = net + 1;
    uint32_t last = (net | ~mask) - 1;
    if (mask == 0xffffffffu) first = last = net;

    for (uint32_t h = first; h <= last; h++) {
        if (h != self) {
            for (size_t p = 0; p < sizeof P / sizeof P[0]; p++) {
                int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
                if (s >= 0) {
                    struct sockaddr_in sa = {
                        .sin_family = AF_INET,
                        .sin_port = htons(P[p]),
                        .sin_addr.s_addr = htonl(h)
                    };
                    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0 ||
                        errno == ECONNREFUSED) {
                        add_found(h, "-");
                        close(s);
                    } else if (errno == EINPROGRESS) {
                        pf[n].fd = s;
                        pf[n].events = POLLOUT;
                        pf[n].revents = 0;
                        ips[n++] = h;
                        if (n == BATCH) flush_batch(pf, ips, &n);
                    } else {
                        close(s);
                    }
                }
            }
        }
        if (h == 0xffffffffu) break;
    }
    flush_batch(pf, ips, &n);
}

int nv_scan(const struct nv_subnet *subs, int nsubs, const struct nv_opts *opt,
            struct nv_host *out, int max) {
    struct rlimit rl;
    if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur < 4096) {
        rl.rlim_cur = rl.rlim_max < 4096 ? rl.rlim_max : 4096;
        setrlimit(RLIMIT_NOFILE, &rl);
    }

    int nh = 0;
    for (int i = 0; i < nsubs; i++) {
        const struct nv_subnet *r = &subs[i];
        nfound = 0;
        if (!strcmp(r->kind, "none"))
            continue;

        uint32_t mask = r->plen ? 0xffffffffu << (32 - r->plen) : 0;
        if (r->self && (r->self & mask) == r->net) {
            char smac[24];
            iface_mac(r->iface, smac, sizeof smac);
            add_found(r->self, smac);
        }
        if (!opt->no_probe) {
            if ((uint64_t)(~mask) + 1 > (uint64_t)opt->max_hosts) {
                char netbuf[16];
                fprintf(stderr, "netvis: %s/%d too large, skipping sweep\n",
                        nv_ipstr(r->net, netbuf), r->plen);
            } else {
                probe_subnet(r->net, mask, r->self);
            }
        }
        FILE *f = fopen("/proc/net/arp", "r");
        if (f) {
            char l[256], ips[64], hw[64], mac[64], mk[64], dev[64];
            unsigned fl;
            if (fgets(l, sizeof l, f)) {
                while (fgets(l, sizeof l, f)) {
                    if (sscanf(l, "%63s %63s %x %63s %63s %63s",
                               ips, hw, &fl, mac, mk, dev) != 6)
                        continue;
                    struct in_addr a;
                    if (!(fl & 2) || strcmp(dev, r->iface) ||
                        inet_pton(AF_INET, ips, &a) != 1)
                        continue;
                    uint32_t h = ntohl(a.s_addr);
                    if ((h & mask) != r->net) continue;
                    add_found(h, mac);
                }
            }
            fclose(f);
        }

        for (int k = 0; k < nfound && nh < max; k++) {
            struct nv_host *h = &out[nh++];
            h->sub = i;
            h->ip = found[k].ip;
            h->self = (r->self != 0 && found[k].ip == r->self);
            snprintf(h->mac, sizeof h->mac, "%.17s", found[k].mac);
            snprintf(h->name, sizeof h->name, "-");
            snprintf(h->vendor, sizeof h->vendor, "-");
            snprintf(h->svc, sizeof h->svc, "-");
            if (!opt->no_dns) {
                struct sockaddr_in sa = {
                    .sin_family = AF_INET,
                    .sin_addr.s_addr = htonl(h->ip)
                };
                char tmp[NI_MAXHOST];
                if (!getnameinfo((struct sockaddr *)&sa, sizeof sa,
                                 tmp, sizeof tmp, NULL, 0, NI_NAMEREQD)) {
                    snprintf(h->name, sizeof h->name, "%.255s", tmp);
                }
            }
        }
    }
    return nh;
}

void nv_print_hosts(const struct nv_subnet *subs, int nsubs,
                    const struct nv_host *hosts, int nhosts, int enriched) {
    char netbuf[16], ipbuf[16];
    for (int i = 0; i < nsubs; i++) {
        const struct nv_subnet *s = &subs[i];
        int any = 0;
        for (int h = 0; h < nhosts; h++) {
            if (hosts[h].sub != i) continue;
            any = 1;
            const struct nv_host *x = &hosts[h];
            printf("%s\t%s\t%s/%d\t%s\t%s\t%s\t%s",
                   s->iface, s->kind, nv_ipstr(s->net, netbuf), s->plen,
                   nv_ipstr(x->ip, ipbuf), x->mac, x->name,
                   x->self ? "self" : "-");
            if (enriched)
                printf("\t%s\t%s", x->vendor[0] ? x->vendor : "-",
                       x->svc[0] ? x->svc : "-");
            putchar('\n');
        }
        if (!any) {
            printf("%s\t%s\t%s/%d\t-\t-\t-\t-",
                   s->iface, s->kind, nv_ipstr(s->net, netbuf), s->plen);
            if (enriched) printf("\t-\t-");
            putchar('\n');
        }
    }
}
