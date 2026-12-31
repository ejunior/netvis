#include "netvis.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

const char *nv_ipstr(uint32_t host_ip, char buf[static NV_IP_STR_MAX]) {
    struct in_addr addr = { .s_addr = htonl(host_ip) };
    return inet_ntop(AF_INET, &addr, buf, NV_IP_STR_MAX);
}

const char *nv_kind_str(enum nv_net_kind kind) {
    switch (kind) {
    case NV_KIND_LAN:  return "lan";
    case NV_KIND_VPN:  return "vpn";
    case NV_KIND_NONE: return "none";
    }
    return "none";
}

bool nv_kind_from_str(const char *text, enum nv_net_kind *out) {
    if (text == nullptr)
        return false;
    if (strcmp(text, "lan") == 0) {
        *out = NV_KIND_LAN;
        return true;
    }
    if (strcmp(text, "vpn") == 0) {
        *out = NV_KIND_VPN;
        return true;
    }
    if (strcmp(text, "none") == 0) {
        *out = NV_KIND_NONE;
        return true;
    }
    return false;
}

long nv_now_ms(void) {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ts.tv_sec * 1'000L) + (ts.tv_nsec / 1'000'000L);
}

void nv_raise_nofile_limit(unsigned long target) {
    struct rlimit limit = {};
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0 || limit.rlim_cur >= target)
        return;
    limit.rlim_cur = limit.rlim_max < target ? limit.rlim_max : target;
    (void)setrlimit(RLIMIT_NOFILE, &limit);
}

void nv_trim_eol(char *buf, size_t cap) {
    if (cap == 0U)
        return;
    size_t len = strcspn(buf, "\r\n");
    if (len < cap)
        buf[len] = '\0';
    else
        buf[cap - 1U] = '\0';
}

bool nv_parse_u32_base(const char *text, int base, uint32_t *out) {
    if (text == nullptr || text[0] == '\0' || text[0] == '-')
        return false;
    errno = 0;
    char *end = nullptr;
    unsigned long value = strtoul(text, &end, base);
    if (errno != 0 || end == text || *end != '\0' || value > 0xffff'ffffUL)
        return false;
    *out = (uint32_t)value;
    return true;
}

bool nv_parse_int_range(const char *text, int min_val, int max_val, int *out) {
    if (text == nullptr || text[0] == '\0')
        return false;
    errno = 0;
    char *end = nullptr;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0')
        return false;
    if (value < (long)min_val || value > (long)max_val)
        return false;
    *out = (int)value;
    return true;
}

bool nv_parse_cidr(const char *text, uint32_t *net_out, int *prefix_out) {
    if (text == nullptr)
        return false;

    const char *slash = strchr(text, '/');
    if (slash == nullptr || slash == text)
        return false;

    size_t ip_len = (size_t)(slash - text);
    if (ip_len >= NV_IP_STR_MAX)
        return false;

    char ip_text[NV_IP_STR_MAX] = {};
    memcpy(ip_text, text, ip_len);
    ip_text[ip_len] = '\0';

    int prefix_len = 0;
    if (!nv_parse_int_range(slash + 1, 0, 32, &prefix_len))
        return false;

    struct in_addr addr = {};
    if (inet_pton(AF_INET, ip_text, &addr) != 1)
        return false;

    *net_out = ntohl(addr.s_addr) & nv_prefix_mask(prefix_len);
    *prefix_out = prefix_len;
    return true;
}

int nv_term_width(void) {
    bool is_tty = isatty(STDOUT_FILENO) != 0;
    if (is_tty) {
        struct winsize ws = {};
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
            return (int)ws.ws_col;
    }

    const char *cols_env = getenv("COLUMNS");
    int cols = 0;
    if (cols_env != nullptr && nv_parse_int_range(cols_env, 1, 10'000, &cols))
        return cols;

    return is_tty ? 80 : 0;
}

static struct {
    pthread_t thread;
    pthread_mutex_t mtx;
    pthread_cond_t cond;
    bool active;
    bool stop;
} nv_prog = {
    .mtx = PTHREAD_MUTEX_INITIALIZER,
    .cond = PTHREAD_COND_INITIALIZER,
};

static void *progress_worker(void *arg) {
    (void)arg;
    static const char *const FRAMES[] = {
        "...", "o..", "Oo.", "oOo", ".oO", "..o",
    };
    size_t frame = 0;

    pthread_mutex_lock(&nv_prog.mtx);
    while (!nv_prog.stop) {
        fprintf(stderr, "\r%s", FRAMES[frame]);
        fflush(stderr);
        frame = (frame + 1U) % NV_COUNTOF(FRAMES);

        struct timespec ts = {};
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 120'000'000L;
        if (ts.tv_nsec >= 1'000'000'000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1'000'000'000L;
        }
        (void)pthread_cond_timedwait(&nv_prog.cond, &nv_prog.mtx, &ts);
    }
    pthread_mutex_unlock(&nv_prog.mtx);
    return nullptr;
}

void nv_progress_start(void) {
    if (!isatty(STDOUT_FILENO) || !isatty(STDERR_FILENO))
        return;

    pthread_mutex_lock(&nv_prog.mtx);
    if (!nv_prog.active) {
        nv_prog.stop = false;
        if (pthread_create(&nv_prog.thread, nullptr, progress_worker, nullptr) == 0)
            nv_prog.active = true;
    }
    pthread_mutex_unlock(&nv_prog.mtx);
}

void nv_progress_stop(void) {
    pthread_mutex_lock(&nv_prog.mtx);
    if (!nv_prog.active) {
        pthread_mutex_unlock(&nv_prog.mtx);
        return;
    }
    nv_prog.stop = true;
    pthread_cond_signal(&nv_prog.cond);
    pthread_mutex_unlock(&nv_prog.mtx);

    (void)pthread_join(nv_prog.thread, nullptr);
    nv_prog.active = false;
    fputs("\r   \r", stderr);
    fflush(stderr);
}
