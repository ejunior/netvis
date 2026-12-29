/* netvis-enrich: stdin netvis-scan TSV -> same columns + vendor + services.
 * Sources (each optional, skipped if unavailable):
 *   avahi-browse -arpt   mDNS hostnames and service types
 *   OUI file             MAC vendor (ieee-data / hwdata); locally-administered MACs flagged
 *   TCP port/banner      open common ports plus SSH/VNC/HTTP/TLS banners (no root)
 * Flags: -A no avahi, -V no vendor lookup, -P no port/banner probing */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#define MAXAV 1024
#define MAXROWS 4096
#define MAXBANNERS 256
#define CONNECT_BATCH 400
#define BUF_CAP 4096

static struct { char ip[16], host[128], svc[512]; } av[MAXAV];
static int nav;

static struct { char line[2048]; } rows[MAXROWS];
static int nrows;

/* kind: 0=port only, 1=server-speaks banner (SSH/VNC), 2=HTTP GET, 3=TLS 1.2 ClientHello */
static const struct { uint16_t port; const char *name; int kind; } PORTS[] = {
    { 22, "ssh", 1 }, { 23, "telnet", 0 }, { 53, "dns", 0 },
    { 80, "http", 2 }, { 139, "netbios", 0 }, { 443, "https", 3 },
    { 445, "smb", 0 }, { 548, "afp", 0 }, { 631, "ipp", 0 },
    { 1883, "mqtt", 0 }, { 3000, "http:3000", 2 }, { 3306, "mysql", 0 },
    { 3389, "rdp", 0 }, { 5432, "postgres", 0 }, { 5900, "vnc", 1 },
    { 6379, "redis", 0 }, { 8000, "http:8000", 2 }, { 8006, "proxmox", 3 },
    { 8080, "http:8080", 2 }, { 8443, "https:8443", 3 },
    { 9000, "http:9000", 2 }, { 9090, "http:9090", 2 }, { 9100, "printer", 0 },
};
#define NPORTS (sizeof PORTS / sizeof PORTS[0])

static struct { char ip[16]; char svc[512]; } probed[MAXROWS];
static int nprobed;

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static void unescape(char *s) { /* avahi \DDD decimal escapes */
    char *o = s;
    for (; *s; s++) {
        if (s[0] == '\\' && isdigit((unsigned char)s[1]) && isdigit((unsigned char)s[2]) && isdigit((unsigned char)s[3])) {
            *o++ = (char)atoi((char[]){ s[1], s[2], s[3], 0 }); s += 3;
        } else *o++ = *s;
    }
    *o = 0;
}

static int has_svc_token(const char *list, const char *tok) {
    size_t tl = strlen(tok);
    const char *p = list;
    while (*p) {
        const char *c = strchr(p, ',');
        const char *end = c ? c : p + strlen(p);
        const char *par = memchr(p, '(', (size_t)(end - p));
        size_t nl = par ? (size_t)(par - p) : (size_t)(end - p);
        if (nl == tl && !strncmp(p, tok, tl)) return 1;
        if (!c) break;
        p = c + 1;
    }
    return 0;
}

static void add_svc_str(char *dst, size_t cap, const char *name, const char *banner) {
    if (has_svc_token(dst, name)) return;
    size_t l = strlen(dst);
    if (l >= cap - 1) return;
    if (banner && banner[0])
        snprintf(dst + l, cap - l, "%s%s(%s)", l ? "," : "", name, banner);
    else
        snprintf(dst + l, cap - l, "%s%s", l ? "," : "", name);
}

static void load_avahi(void) {
    FILE *p = popen("avahi-browse -arpt 2>/dev/null", "r");
    if (!p) return;
    char line[2048];
    while (fgets(line, sizeof line, p)) {
        if (line[0] != '=') continue;
        char *f[10], *s = line; int n = 0;
        line[strcspn(line, "\n")] = 0;
        while (n < 10 && (f[n++] = s)) { s = strchr(s, ';'); if (s) *s++ = 0; else break; }
        if (n < 9 || strcmp(f[2], "IPv4")) continue;
        int i; for (i = 0; i < nav && strcmp(av[i].ip, f[7]); i++);
        if (i == nav) { if (nav == MAXAV) continue; nav++; snprintf(av[i].ip, 16, "%s", f[7]); }
        unescape(f[6]);
        if (!av[i].host[0]) snprintf(av[i].host, sizeof av[i].host, "%s", f[6]);
        char svc[64]; const char *t = f[4]; if (*t == '_') t++;
        snprintf(svc, sizeof svc, "%s", t);
        char *dot = strchr(svc, '.'); if (dot) *dot = 0;
        add_svc_str(av[i].svc, sizeof av[i].svc, svc, NULL);
    }
    pclose(p);
}

static const char *ouifile(void) {
    static const char *c[] = { "/usr/share/ieee-data/oui.txt", "/var/lib/ieee-data/oui.txt", "/usr/share/hwdata/oui.txt", 0 };
    for (int i = 0; c[i]; i++) if (!access(c[i], R_OK)) return c[i];
    return 0;
}

static void vendor(const char *mac, char *out, size_t n) {
    unsigned b[3];
    snprintf(out, n, "-");
    if (sscanf(mac, "%x:%x:%x", &b[0], &b[1], &b[2]) != 3) return;
    if (b[0] & 2) { snprintf(out, n, "(random-mac)"); return; }
    const char *file = ouifile(); if (!file) return;
    FILE *f = fopen(file, "r"); if (!f) return;
    char key[16], line[512];
    snprintf(key, sizeof key, "%02X-%02X-%02X", b[0], b[1], b[2]);
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, 8) || !strstr(line, "(hex)")) continue;
        char *v = strstr(line, "(hex)") + 5;
        while (*v == ' ' || *v == '\t') v++;
        v[strcspn(v, "\r\n")] = 0;
        snprintf(out, n, "%s", *v ? v : "-");
        break;
    }
    fclose(f);
}

static void sanitize_banner(const char *in, size_t inlen, char *out, size_t cap) {
    size_t j = 0;
    int sp = 1;
    for (size_t i = 0; i < inlen && j < cap - 1; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c < 0x20 || c > 0x7e) c = ' ';
        if (c == ',' || c == '\t' || c == '(' || c == ')' || c == '{' || c == '}') c = ' ';
        if (c == ' ') {
            if (!sp && j < cap - 1) out[j++] = ' ';
            sp = 1;
        } else {
            out[j++] = (char)c;
            sp = 0;
        }
    }
    while (j > 0 && out[j - 1] == ' ') j--;
    out[j] = 0;
}

static const char *find_ci(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (!nlen || hlen < nlen) return NULL;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        size_t k = 0;
        while (k < nlen && tolower((unsigned char)hay[i + k]) == tolower((unsigned char)needle[k])) k++;
        if (k == nlen) return hay + i;
    }
    return NULL;
}

static int is_generic_title(const char *t) {
    if (!t[0]) return 1;
    static const char *bad[] = {
        "301 ", "302 ", "307 ", "308 ", "400 ", "401 ", "403 ", "404 ",
        "Moved", "Found", "Redirect", "301", "302", "401", "403", "404", NULL
    };
    for (int i = 0; bad[i]; i++) {
        size_t l = strlen(bad[i]);
        if (!strncasecmp(t, bad[i], l) && (bad[i][l - 1] == ' ' || t[l] == 0 || !strncasecmp(bad[i], "Moved", 5) || !strncasecmp(bad[i], "Found", 5) || !strncasecmp(bad[i], "Redirect", 8)))
            return 1;
    }
    return 0;
}

static int extract_http_banner(const char *buf, size_t len, char *out, size_t cap) {
    out[0] = 0;
    const char *ts = find_ci(buf, len, "<title");
    if (ts) {
        const char *gt = memchr(ts, '>', len - (size_t)(ts - buf));
        if (gt) {
            gt++;
            const char *te = find_ci(gt, len - (size_t)(gt - buf), "</title>");
            if (te && te > gt) {
                char tmp[64];
                sanitize_banner(gt, (size_t)(te - gt), tmp, sizeof tmp);
                if (!is_generic_title(tmp)) {
                    snprintf(out, cap, "%.32s", tmp);
                    return 1;
                }
            }
        }
    }
    const char *hdr_end = find_ci(buf, len, "\r\n\r\n");
    size_t hlen = hdr_end ? (size_t)(hdr_end - buf) : len;
    const char *p = buf;
    while (p < buf + hlen) {
        const char *nl = memchr(p, '\n', hlen - (size_t)(p - buf));
        size_t ll = nl ? (size_t)(nl - p) : hlen - (size_t)(p - buf);
        if (ll > 7 && !strncasecmp(p, "Server:", 7)) {
            const char *v = p + 7;
            size_t vl = ll - 7;
            while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
            sanitize_banner(v, vl, out, cap);
            return out[0] != 0;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int build_tls_client_hello(uint8_t *pkt, size_t cap) {
    if (cap < 128) return 0;
    static const uint8_t suites[] = {
        0xc0, 0x2f, /* TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 */
        0xc0, 0x30, /* TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 */
        0xc0, 0x2b, /* TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */
        0xc0, 0x2c, /* TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 */
        0x00, 0x9c, /* TLS_RSA_WITH_AES_128_GCM_SHA256 */
        0x00, 0x9d, /* TLS_RSA_WITH_AES_256_GCM_SHA384 */
        0xc0, 0x13, /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA */
        0x00, 0x2f, /* TLS_RSA_WITH_AES_128_CBC_SHA */
    };
    static const uint8_t exts[] = {
        /* supported_groups: x25519, secp256r1, secp384r1 */
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        /* ec_point_formats: uncompressed */
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
        /* signature_algorithms */
        0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a,
        0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x05, 0x01,
    };
    size_t pos = 0;
    pkt[pos++] = 0x16; pkt[pos++] = 0x03; pkt[pos++] = 0x01;
    size_t rec_len_pos = pos; pos += 2;
    pkt[pos++] = 0x01; /* ClientHello */
    size_t hs_len_pos = pos; pos += 3;
    pkt[pos++] = 0x03; pkt[pos++] = 0x03; /* TLS 1.2 */
    for (int i = 0; i < 32; i++) pkt[pos++] = (uint8_t)(0x41 + i); /* random */
    pkt[pos++] = 0x00; /* session id length */
    pkt[pos++] = 0x00; pkt[pos++] = (uint8_t)sizeof suites;
    memcpy(pkt + pos, suites, sizeof suites); pos += sizeof suites;
    pkt[pos++] = 0x01; pkt[pos++] = 0x00; /* compression: null */
    pkt[pos++] = 0x00; pkt[pos++] = (uint8_t)sizeof exts;
    memcpy(pkt + pos, exts, sizeof exts); pos += sizeof exts;

    size_t hs_body = pos - (hs_len_pos + 3);
    size_t rec_body = pos - (rec_len_pos + 2);
    pkt[hs_len_pos] = (uint8_t)((hs_body >> 16) & 0xff);
    pkt[hs_len_pos + 1] = (uint8_t)((hs_body >> 8) & 0xff);
    pkt[hs_len_pos + 2] = (uint8_t)(hs_body & 0xff);
    pkt[rec_len_pos] = (uint8_t)((rec_body >> 8) & 0xff);
    pkt[rec_len_pos + 1] = (uint8_t)(rec_body & 0xff);
    return (int)pos;
}

static int extract_tls_cn(const uint8_t *raw, size_t rlen, char *out, size_t cap) {
    out[0] = 0;
    uint8_t hs[BUF_CAP];
    size_t hlen = 0, pos = 0;
    while (pos + 5 <= rlen) {
        uint8_t rtype = raw[pos];
        size_t flen = ((size_t)raw[pos + 3] << 8) | raw[pos + 4];
        pos += 5;
        if (pos + flen > rlen) flen = rlen - pos;
        if (rtype == 0x16) {
            size_t copy = flen;
            if (hlen + copy > sizeof hs) copy = sizeof hs - hlen;
            memcpy(hs + hlen, raw + pos, copy);
            hlen += copy;
        }
        pos += flen;
    }
    /* Walk handshake messages to find Certificate (0x0b) */
    pos = 0;
    while (pos + 4 <= hlen) {
        uint8_t ht = hs[pos];
        size_t ml = ((size_t)hs[pos + 1] << 16) | ((size_t)hs[pos + 2] << 8) | hs[pos + 3];
        pos += 4;
        if (ht == 0x0b) {
            if (pos + 6 > hlen) return 0;
            size_t clen = ((size_t)hs[pos + 3] << 16) | ((size_t)hs[pos + 4] << 8) | hs[pos + 5];
            size_t start = pos + 6;
            size_t end = start + clen;
            if (end > hlen) end = hlen;
            if (ml && pos + ml < end) end = pos + ml;
            /* Scan leaf cert for OID 2.5.4.3 (CN): 06 03 55 04 03 <tag> <len> <value> */
            static const uint8_t oid_cn[5] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
            int found = 0;
            for (size_t i = start; i + 7 < end; i++) {
                if (memcmp(hs + i, oid_cn, 5) != 0) continue;
                uint8_t tag = hs[i + 5];
                uint8_t vlen = hs[i + 6];
                if (tag != 0x0c && tag != 0x13 && tag != 0x14 && tag != 0x16) continue;
                if (vlen < 1 || vlen > 64 || i + 7 + vlen > end) continue;
                sanitize_banner((const char *)(hs + i + 7), vlen, out, cap);
                if (out[0]) found = 1;
            }
            return found;
        }
        if (pos + ml > hlen) break;
        pos += ml;
    }
    return 0;
}

static void extract_banner(uint16_t port, int kind, const uint8_t *buf, size_t len, char *out, size_t cap) {
    out[0] = 0;
    if (!len) return;
    if (kind == 1) {
        const char *s = (const char *)buf;
        size_t l = len;
        const char *nl = memchr(s, '\n', l);
        if (nl) l = (size_t)(nl - s);
        if (l && s[l - 1] == '\r') l--;
        if (port == 22) {
            if (l > 8 && !strncmp(s, "SSH-2.0-", 8)) { s += 8; l -= 8; }
            else if (l > 9 && !strncmp(s, "SSH-1.99-", 9)) { s += 9; l -= 9; }
            const char *sp = memchr(s, ' ', l);
            if (sp) l = (size_t)(sp - s);
        }
        sanitize_banner(s, l, out, cap);
    } else if (kind == 2) {
        extract_http_banner((const char *)buf, len, out, cap);
    } else if (kind == 3) {
        extract_tls_cn(buf, len, out, cap);
    }
}

struct bsock {
    int fd;
    int pi;   /* index in probed[] */
    int p;    /* index in PORTS[] */
    size_t len;
    uint8_t buf[BUF_CAP];
};

static struct bsock banners[MAXBANNERS];
static int nbanners;

static void record_open(int pi, int p, int fd) {
    if (PORTS[p].kind == 0 || nbanners >= MAXBANNERS) {
        close(fd);
        add_svc_str(probed[pi].svc, sizeof probed[pi].svc, PORTS[p].name, NULL);
        return;
    }
    struct bsock *b = &banners[nbanners++];
    b->fd = fd;
    b->pi = pi;
    b->p = p;
    b->len = 0;
    if (PORTS[p].kind == 2) {
        char req[128];
        int rl = snprintf(req, sizeof req, "GET / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", probed[pi].ip);
        if (rl > 0) (void)send(fd, req, (size_t)rl, MSG_DONTWAIT | MSG_NOSIGNAL);
    } else if (PORTS[p].kind == 3) {
        uint8_t hello[128];
        int hl = build_tls_client_hello(hello, sizeof hello);
        if (hl > 0) (void)send(fd, hello, (size_t)hl, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
}

static void flush_connects(struct pollfd *pf, int *pis, int *ps, int *np) {
    int n = *np;
    if (!n) return;
    long end = now_ms() + 600;
    int left = n;
    while (left > 0) {
        long w = end - now_ms();
        if (w <= 0) break;
        if (poll(pf, (nfds_t)n, (int)w) <= 0) break;
        for (int i = 0; i < n; i++) {
            if (pf[i].fd < 0 || !(pf[i].revents & (POLLOUT | POLLERR | POLLHUP))) continue;
            int err = 0;
            socklen_t l = sizeof err;
            getsockopt(pf[i].fd, SOL_SOCKET, SO_ERROR, &err, &l);
            if (err == 0) record_open(pis[i], ps[i], pf[i].fd);
            else close(pf[i].fd);
            pf[i].fd = -1;
            left--;
        }
    }
    for (int i = 0; i < n; i++) if (pf[i].fd >= 0) close(pf[i].fd);
    *np = 0;
}

static void drain_banners(void) {
    if (!nbanners) return;
    struct pollfd pf[MAXBANNERS];
    int active = nbanners;
    for (int i = 0; i < nbanners; i++) {
        pf[i].fd = banners[i].fd;
        pf[i].events = POLLIN;
        pf[i].revents = 0;
    }
    long end = now_ms() + 600;
    while (active > 0) {
        long w = end - now_ms();
        if (w <= 0) break;
        if (poll(pf, (nfds_t)nbanners, (int)w) <= 0) break;
        for (int i = 0; i < nbanners; i++) {
            if (pf[i].fd < 0 || !(pf[i].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            struct bsock *b = &banners[i];
            int done = 0;
            if (b->len < BUF_CAP) {
                ssize_t r = recv(b->fd, b->buf + b->len, BUF_CAP - b->len, MSG_DONTWAIT);
                if (r > 0) b->len += (size_t)r;
                else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) done = 1;
            } else done = 1;

            int kind = PORTS[b->p].kind;
            if (!done && kind == 1 && memchr(b->buf, '\n', b->len)) done = 1;
            if (!done && kind == 2 && find_ci((const char *)b->buf, b->len, "</title>")) done = 1;
            if (!done && kind == 3) {
                char tmp[40];
                if (extract_tls_cn(b->buf, b->len, tmp, sizeof tmp)) done = 1;
            }
            if (done) {
                close(b->fd);
                b->fd = -1;
                pf[i].fd = -1;
                active--;
            }
        }
    }
    for (int i = 0; i < nbanners; i++) {
        struct bsock *b = &banners[i];
        if (b->fd >= 0) close(b->fd);
        char ban[36];
        extract_banner(PORTS[b->p].port, PORTS[b->p].kind, b->buf, b->len, ban, sizeof ban);
        add_svc_str(probed[b->pi].svc, sizeof probed[b->pi].svc, PORTS[b->p].name, ban);
    }
    nbanners = 0;
}

static void probe_ports(void) {
    if (!nprobed) return;
    struct rlimit rl;
    if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur < 4096) {
        rl.rlim_cur = rl.rlim_max < 4096 ? rl.rlim_max : 4096;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    struct pollfd pf[CONNECT_BATCH];
    int pis[CONNECT_BATCH], ps[CONNECT_BATCH], np = 0;
    for (int i = 0; i < nprobed; i++) {
        struct in_addr a;
        if (inet_pton(AF_INET, probed[i].ip, &a) != 1) continue;
        for (int p = 0; p < (int)NPORTS; p++) {
            int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (s < 0) continue;
            struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(PORTS[p].port), .sin_addr = a };
            int rc = connect(s, (struct sockaddr *)&sa, sizeof sa);
            if (rc == 0) {
                record_open(i, p, s);
            } else if (errno == EINPROGRESS) {
                pf[np].fd = s;
                pf[np].events = POLLOUT;
                pf[np].revents = 0;
                pis[np] = i;
                ps[np] = p;
                np++;
                if (np == CONNECT_BATCH) flush_connects(pf, pis, ps, &np);
            } else {
                close(s);
            }
            if (nbanners >= MAXBANNERS - 16) {
                flush_connects(pf, pis, ps, &np);
                drain_banners();
            }
        }
    }
    flush_connects(pf, pis, ps, &np);
    drain_banners();
}

static void add_unique_ip(const char *ip) {
    struct in_addr a;
    if (!strcmp(ip, "-") || inet_pton(AF_INET, ip, &a) != 1) return;
    for (int i = 0; i < nprobed; i++) if (!strcmp(probed[i].ip, ip)) return;
    if (nprobed < MAXROWS) {
        snprintf(probed[nprobed].ip, 16, "%s", ip);
        probed[nprobed].svc[0] = 0;
        nprobed++;
    }
}

static void merge_svcs(char *dst, size_t cap, const char *src) {
    if (!src || !src[0]) return;
    char tmp[512];
    snprintf(tmp, sizeof tmp, "%s", src);
    char *s = tmp;
    while (*s) {
        char *c = strchr(s, ',');
        if (c) *c = 0;
        char tok[64];
        snprintf(tok, sizeof tok, "%.63s", s);
        char *par = strchr(tok, '(');
        if (par) *par = 0;
        if (tok[0] && !has_svc_token(dst, tok)) {
            size_t l = strlen(dst);
            if (l < cap - 1) snprintf(dst + l, cap - l, "%s%.510s", l ? "," : "", s);
        }
        if (!c) break;
        s = c + 1;
    }
}

int main(int argc, char **argv) {
    int noav = 0, nov = 0, noport = 0, c;
    while ((c = getopt(argc, argv, "AVP")) != -1) {
        if (c == 'A') noav = 1;
        else if (c == 'V') nov = 1;
        else if (c == 'P') noport = 1;
        else { fprintf(stderr, "usage: netvis-enrich [-A] [-V] [-P]\n"); return 2; }
    }
    while (nrows < MAXROWS && fgets(rows[nrows].line, sizeof rows[nrows].line, stdin)) {
        rows[nrows].line[strcspn(rows[nrows].line, "\n")] = 0;
        char copy[2048], *f[16], *s = copy; int n = 0;
        snprintf(copy, sizeof copy, "%s", rows[nrows].line);
        while (n < 16) { f[n++] = s; s = strchr(s, '\t'); if (!s) break; *s++ = 0; }
        if (n < 7) continue;
        add_unique_ip(f[3]);
        nrows++;
    }
    if (!noav) load_avahi();
    if (!noport) probe_ports();

    for (int r = 0; r < nrows; r++) {
        char *f[16], *s = rows[r].line; int n = 0;
        while (n < 16) { f[n++] = s; s = strchr(s, '\t'); if (!s) break; *s++ = 0; }
        if (n < 7) continue;
        const char *host = f[5];
        char ven[128] = "-", svc[512] = "";
        for (int i = 0; i < nav; i++) if (!strcmp(av[i].ip, f[3])) {
            if (!strcmp(host, "-") && av[i].host[0]) host = av[i].host;
            merge_svcs(svc, sizeof svc, av[i].svc);
        }
        for (int i = 0; i < nprobed; i++) if (!strcmp(probed[i].ip, f[3])) {
            merge_svcs(svc, sizeof svc, probed[i].svc);
        }
        if (!nov) vendor(f[4], ven, sizeof ven);
        printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
               f[0], f[1], f[2], f[3], f[4], host, f[6], ven, svc[0] ? svc : "-");
    }
    return 0;
}
