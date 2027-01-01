#include "netvis.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdckdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static constexpr int MAX_AVAHI_ENTRIES        = 1'024;
static constexpr int AVAHI_TIMEOUT_MS         = 3'000;
static constexpr int AVAHI_KILL_GRACE_MS      = 200;
static constexpr int MAX_UNIQUE_IPS           = 4'096;
static constexpr int MAX_BANNER_SOCKETS       = 256;
static constexpr int CONNECT_BATCH_SIZE       = 400;
static constexpr int CONNECT_TIMEOUT_MS       = 600;
static constexpr int BANNER_TIMEOUT_MS        = 600;
static constexpr size_t BANNER_BUF_CAP        = 4'096;
static constexpr size_t BANNER_TEXT_MAX       = 36;
static constexpr unsigned long NOFILE_CAP     = 4'096;
static constexpr unsigned LOCAL_ADMIN_MAC_BIT = 0b0000'0010U;

static constexpr uint8_t TLS_RECORD_HANDSHAKE = 0x16U;
static constexpr uint8_t TLS_HS_CLIENT_HELLO  = 0x01U;
static constexpr uint8_t TLS_HS_CERTIFICATE   = 0x0bU;

enum probe_kind : int {
    PROBE_PORT_ONLY = 0, /* report service name only */
    PROBE_GREETING,      /* server speaks first (SSH, VNC) */
    PROBE_HTTP,          /* send minimal HTTP/1.0 GET, parse title/Server */
    PROBE_TLS_CERT,      /* send TLS 1.2 ClientHello, parse leaf cert CN */
};

/* Ordered largest-to-smallest alignment to minimize struct padding. */
struct port_spec {
    const char *name;
    enum probe_kind kind;
    uint16_t port;
};
static_assert(sizeof(struct port_spec) <= 16U);

static const struct port_spec COMMON_PORTS[] = {
    { "ssh",        PROBE_GREETING,  22   },
    { "telnet",     PROBE_PORT_ONLY, 23   },
    { "dns",        PROBE_PORT_ONLY, 53   },
    { "http",       PROBE_HTTP,      80   },
    { "netbios",    PROBE_PORT_ONLY, 139  },
    { "https",      PROBE_TLS_CERT,  443  },
    { "smb",        PROBE_PORT_ONLY, 445  },
    { "afp",        PROBE_PORT_ONLY, 548  },
    { "ipp",        PROBE_PORT_ONLY, 631  },
    { "mqtt",       PROBE_PORT_ONLY, 1883 },
    { "http:3000",  PROBE_HTTP,      3000 },
    { "mysql",      PROBE_PORT_ONLY, 3306 },
    { "rdp",        PROBE_PORT_ONLY, 3389 },
    { "postgres",   PROBE_PORT_ONLY, 5432 },
    { "vnc",        PROBE_GREETING,  5900 },
    { "redis",      PROBE_PORT_ONLY, 6379 },
    { "http:8000",  PROBE_HTTP,      8000 },
    { "proxmox",    PROBE_TLS_CERT,  8006 },
    { "http:8080",  PROBE_HTTP,      8080 },
    { "https:8443", PROBE_TLS_CERT,  8443 },
    { "http:9000",  PROBE_HTTP,      9000 },
    { "http:9090",  PROBE_HTTP,      9090 },
    { "printer",    PROBE_PORT_ONLY, 9100 },
};

static constexpr size_t COMMON_PORT_COUNT = NV_COUNTOF(COMMON_PORTS);

struct avahi_entry {
    char ip[NV_IP_STR_MAX];
    char host[128];
    char svc[NV_SVC_MAX];
};

struct avahi_cache {
    struct avahi_entry entries[MAX_AVAHI_ENTRIES];
    int count;
};

struct probed_host {
    uint32_t ip;
    char ip_text[NV_IP_STR_MAX];
    char svc[NV_SVC_MAX];
};

struct banner_socket {
    int fd;
    int host_idx;
    size_t port_idx;
    size_t len;
    uint8_t buf[BANNER_BUF_CAP];
};

struct probe_state {
    struct probed_host hosts[MAX_UNIQUE_IPS];
    int host_count;
    struct banner_socket banners[MAX_BANNER_SOCKETS];
    int banner_count;
};

/* ---------- Service list helpers ---------- */

static bool has_service_token(const char *list, const char *token) {
    size_t token_len = strlen(token);
    const char *cur = list;
    while (*cur != '\0') {
        const char *comma = strchr(cur, ',');
        const char *end = comma != nullptr ? comma : cur + strlen(cur);
        const char *paren = memchr(cur, '(', (size_t)(end - cur));
        size_t name_len = paren != nullptr ? (size_t)(paren - cur) : (size_t)(end - cur);
        if (name_len == token_len && strncmp(cur, token, token_len) == 0)
            return true;
        if (comma == nullptr)
            break;
        cur = comma + 1;
    }
    return false;
}

static void append_service(char *dst, size_t cap, const char *name, const char *banner) {
    if (has_service_token(dst, name))
        return;
    size_t used = strlen(dst);
    if (used >= cap - 1U)
        return;
    if (banner != nullptr && banner[0] != '\0')
        snprintf(dst + used, cap - used, "%s%s(%s)", used > 0U ? "," : "", name, banner);
    else
        snprintf(dst + used, cap - used, "%s%s", used > 0U ? "," : "", name);
}

void nv_merge_services(char *dst, size_t cap, const char *src) {
    if (src == nullptr || src[0] == '\0')
        return;

    char copy[NV_SVC_MAX] = {};
    snprintf(copy, sizeof copy, "%s", src);

    char *cur = copy;
    while (*cur != '\0') {
        char *comma = strchr(cur, ',');
        if (comma != nullptr)
            *comma = '\0';

        char token[64] = {};
        snprintf(token, sizeof token, "%.63s", cur);
        char *paren = strchr(token, '(');
        if (paren != nullptr)
            *paren = '\0';

        if (token[0] != '\0' && !has_service_token(dst, token)) {
            size_t used = strlen(dst);
            if (used < cap - 1U)
                snprintf(dst + used, cap - used, "%s%.510s", used > 0U ? "," : "", cur);
        }

        if (comma == nullptr)
            break;
        cur = comma + 1;
    }
}

/* ---------- Avahi / mDNS (via fork + execvp, no shell) ---------- */

static void unescape_avahi(char *text) {
    char *out = text;
    for (const char *in = text; *in != '\0'; in++) {
        if (in[0] == '\\' &&
            isdigit((unsigned char)in[1]) != 0 &&
            isdigit((unsigned char)in[2]) != 0 &&
            isdigit((unsigned char)in[3]) != 0) {
            int byte_val = ((in[1] - '0') * 100) + ((in[2] - '0') * 10) + (in[3] - '0');
            *out++ = (char)byte_val;
            in += 3;
        } else {
            *out++ = *in;
        }
    }
    *out = '\0';
}

static void reap_child_bounded(pid_t child_pid) {
    if (child_pid <= 0)
        return;

    pid_t rc = waitpid(child_pid, nullptr, WNOHANG);
    if (rc == child_pid || (rc < 0 && errno == ECHILD))
        return;

    (void)kill(child_pid, SIGTERM);
    long deadline = nv_now_ms() + AVAHI_KILL_GRACE_MS;
    struct timespec pause_ts = { .tv_sec = 0, .tv_nsec = 10'000'000L };

    while (nv_now_ms() < deadline) {
        (void)nanosleep(&pause_ts, nullptr);
        rc = waitpid(child_pid, nullptr, WNOHANG);
        if (rc == child_pid || (rc < 0 && errno == ECHILD))
            return;
    }

    (void)kill(child_pid, SIGKILL);
    while (waitpid(child_pid, nullptr, 0) < 0 && errno == EINTR) {}
}

static int spawn_avahi_browse(pid_t *child_pid) {
    int pipe_fds[2] = { -1, -1 };
    if (pipe(pipe_fds) != 0)
        return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return -1;
    }

    if (pid == 0) {
        close(pipe_fds[0]);
        if (dup2(pipe_fds[1], STDOUT_FILENO) < 0)
            _exit(127);
        close(pipe_fds[1]);

        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            close(devnull);
        }

        char *const args[] = { "avahi-browse", "-arpt", nullptr };
        execvp("avahi-browse", args);
        _exit(127);
    }

    close(pipe_fds[1]);
    int flags = fcntl(pipe_fds[0], F_GETFL, 0);
    if (flags < 0 ||
        fcntl(pipe_fds[0], F_SETFL, (int)((unsigned)flags | (unsigned)O_NONBLOCK)) < 0) {
        close(pipe_fds[0]);
        reap_child_bounded(pid);
        return -1;
    }

    *child_pid = pid;
    return pipe_fds[0];
}

static void parse_avahi_line(struct avahi_cache *cache, char *line) {
    if (line[0] != '=')
        return;
    nv_trim_eol(line, 2048U);

    char *fields[10] = {};
    int field_count = 0;
    char *cursor = line;
    while (field_count < 10) {
        fields[field_count++] = cursor;
        cursor = strchr(cursor, ';');
        if (cursor == nullptr)
            break;
        *cursor++ = '\0';
    }
    if (field_count < 9 || strcmp(fields[2], "IPv4") != 0)
        return;

    int idx = 0;
    while (idx < cache->count && strcmp(cache->entries[idx].ip, fields[7]) != 0)
        idx++;
    if (idx == cache->count) {
        if (cache->count >= MAX_AVAHI_ENTRIES)
            return;
        cache->count++;
        snprintf(cache->entries[idx].ip, sizeof cache->entries[idx].ip, "%.15s", fields[7]);
    }

    struct avahi_entry *entry = &cache->entries[idx];
    unescape_avahi(fields[6]);
    if (entry->host[0] == '\0')
        snprintf(entry->host, sizeof entry->host, "%.127s", fields[6]);

    const char *raw_svc = fields[4][0] == '_' ? fields[4] + 1 : fields[4];
    char svc_name[64] = {};
    snprintf(svc_name, sizeof svc_name, "%.63s", raw_svc);
    char *dot = strchr(svc_name, '.');
    if (dot != nullptr)
        *dot = '\0';

    append_service(entry->svc, sizeof entry->svc, svc_name, nullptr);
}

static void load_avahi(struct avahi_cache *cache, int timeout_ms) {
    if (timeout_ms <= 0)
        return;

    pid_t child_pid = -1;
    int fd = spawn_avahi_browse(&child_pid);
    if (fd < 0)
        return;

    char line[2048] = {};
    size_t line_len = 0U;
    bool discard_line = false;
    bool eof = false;
    long deadline = nv_now_ms() + (long)timeout_ms;

    while (!eof) {
        long remaining = deadline - nv_now_ms();
        if (remaining <= 0)
            break;

        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int prc = poll(&pfd, 1U, (int)remaining);
        if (prc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (prc == 0)
            break;

        char chunk[1024] = {};
        for (;;) {
            ssize_t got = read(fd, chunk, sizeof chunk);
            if (got > 0) {
                for (ssize_t i = 0; i < got; i++) {
                    char ch = chunk[i];
                    if (ch == '\n') {
                        if (!discard_line) {
                            line[line_len] = '\0';
                            parse_avahi_line(cache, line);
                        }
                        line_len = 0U;
                        discard_line = false;
                    } else if (!discard_line) {
                        if (line_len < sizeof line - 1U)
                            line[line_len++] = ch;
                        else
                            discard_line = true;
                    }
                }
                continue;
            }
            if (got == 0) {
                eof = true;
                break;
            }
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                unsigned rev = (unsigned)pfd.revents;
                if ((rev & (unsigned)POLLIN) == 0U &&
                    (rev & ((unsigned)POLLHUP | (unsigned)POLLERR | (unsigned)POLLNVAL)) != 0U) {
                    eof = true;
                }
                break;
            }
            eof = true;
            break;
        }
    }

    if (eof && !discard_line && line_len > 0U) {
        line[line_len] = '\0';
        parse_avahi_line(cache, line);
    }

    close(fd);
    reap_child_bounded(child_pid);
}

/* ---------- IEEE OUI MAC vendor lookup ---------- */

static const char *find_oui_file(void) {
    static const char *const CANDIDATES[] = {
        "/usr/share/ieee-data/oui.txt",
        "/var/lib/ieee-data/oui.txt",
        "/usr/share/hwdata/oui.txt",
    };
    for (size_t i = 0; i < NV_COUNTOF(CANDIDATES); i++) {
        if (access(CANDIDATES[i], R_OK) == 0)
            return CANDIDATES[i];
    }
    return nullptr;
}

static bool parse_mac_oui(const char *mac, unsigned bytes[static 3]) {
    const char *cursor = mac;
    for (int idx = 0; idx < 3; idx++) {
        char pair[3] = {};
        if (isxdigit((unsigned char)cursor[0]) == 0 ||
            isxdigit((unsigned char)cursor[1]) == 0) {
            return false;
        }
        pair[0] = cursor[0];
        pair[1] = cursor[1];
        pair[2] = '\0';

        uint32_t value = 0U;
        if (!nv_parse_u32_base(pair, 16, &value))
            return false;
        bytes[idx] = value;

        cursor += 2;
        if (idx < 2) {
            if (*cursor != ':')
                return false;
            cursor++;
        }
    }
    return true;
}

struct oui_target {
    uint32_t oui;
    char vendor[NV_VENDOR_MAX];
    bool found;
};

static int compare_oui_target(const void *lhs, const void *rhs) {
    const struct oui_target *a = lhs;
    const struct oui_target *b = rhs;
    if (a->oui != b->oui)
        return a->oui < b->oui ? -1 : 1;
    return 0;
}

static bool parse_oui_hex_dash(const char *line, uint32_t *oui_out) {
    if (isxdigit((unsigned char)line[0]) == 0 ||
        isxdigit((unsigned char)line[1]) == 0 ||
        line[2] != '-' ||
        isxdigit((unsigned char)line[3]) == 0 ||
        isxdigit((unsigned char)line[4]) == 0 ||
        line[5] != '-' ||
        isxdigit((unsigned char)line[6]) == 0 ||
        isxdigit((unsigned char)line[7]) == 0) {
        return false;
    }

    char hex[7] = { line[0], line[1], line[3], line[4], line[6], line[7], '\0' };
    return nv_parse_u32_base(hex, 16, oui_out);
}

static uint32_t oui_from_bytes(const unsigned bytes[static 3]) {
    return (bytes[0] << 16U) | (bytes[1] << 8U) | bytes[2];
}

void nv_resolve_oui_file(const char *path, struct nv_host *hosts, int host_count) {
    if (hosts == nullptr || host_count <= 0)
        return;

    struct oui_target *targets = calloc((size_t)host_count, sizeof *targets);
    if (targets == nullptr) {
        for (int h = 0; h < host_count; h++)
            snprintf(hosts[h].vendor, sizeof hosts[h].vendor, "-");
        return;
    }

    int target_count = 0;
    for (int h = 0; h < host_count; h++) {
        snprintf(hosts[h].vendor, sizeof hosts[h].vendor, "-");
        unsigned bytes[3] = {};
        if (!parse_mac_oui(hosts[h].mac, bytes))
            continue;
        /* IEEE 802 bit 1 (0b0000'0010) marks locally-administered / random MACs. */
        if ((bytes[0] & LOCAL_ADMIN_MAC_BIT) != 0U) {
            snprintf(hosts[h].vendor, sizeof hosts[h].vendor, "(random-mac)");
            continue;
        }
        targets[target_count++].oui = oui_from_bytes(bytes);
    }

    if (target_count == 0 || path == nullptr) {
        free(targets);
        return;
    }

    qsort(targets, (size_t)target_count, sizeof *targets, compare_oui_target);
    int unique_count = 1;
    for (int i = 1; i < target_count; i++) {
        if (targets[i].oui != targets[unique_count - 1].oui)
            targets[unique_count++] = targets[i];
    }

    FILE *file = fopen(path, "r");
    if (file != nullptr) {
        int remaining = unique_count;
        char line[512] = {};
        while (remaining > 0 && fgets(line, sizeof line, file) != nullptr) {
            uint32_t line_oui = 0U;
            if (!parse_oui_hex_dash(line, &line_oui))
                continue;

            struct oui_target key = { .oui = line_oui };
            struct oui_target *match = bsearch(&key, targets, (size_t)unique_count,
                                               sizeof *targets, compare_oui_target);
            if (match == nullptr || match->found)
                continue;

            char *marker = strstr(line, "(hex)");
            if (marker == nullptr)
                continue;

            char *vendor = marker + 5;
            while (*vendor == ' ' || *vendor == '\t')
                vendor++;
            nv_trim_eol(vendor, sizeof line - (size_t)(vendor - line));
            snprintf(match->vendor, sizeof match->vendor, "%.127s",
                     vendor[0] != '\0' ? vendor : "-");
            match->found = true;
            remaining--;
        }
        fclose(file);
    }

    for (int h = 0; h < host_count; h++) {
        unsigned bytes[3] = {};
        if (!parse_mac_oui(hosts[h].mac, bytes))
            continue;
        if ((bytes[0] & LOCAL_ADMIN_MAC_BIT) != 0U)
            continue;

        struct oui_target key = { .oui = oui_from_bytes(bytes) };
        const struct oui_target *match = bsearch(&key, targets, (size_t)unique_count,
                                                 sizeof *targets, compare_oui_target);
        if (match != nullptr && match->found)
            snprintf(hosts[h].vendor, sizeof hosts[h].vendor, "%.127s", match->vendor);
    }

    free(targets);
}

/* ---------- Banner sanitization and extraction ---------- */

void nv_sanitize_banner(const char *in, size_t in_len, char *out, size_t cap) {
    if (cap == 0U)
        return;

    size_t out_len = 0;
    bool prev_space = true;

    for (size_t i = 0; i < in_len && out_len < cap - 1U; i++) {
        unsigned char ch = (unsigned char)in[i];
        if (ch < 0x20U || ch > 0x7eU)
            ch = ' ';
        if (ch == ',' || ch == '\t' || ch == '(' || ch == ')' || ch == '{' || ch == '}')
            ch = ' ';

        if (ch == ' ') {
            if (!prev_space)
                out[out_len++] = ' ';
            prev_space = true;
        } else {
            out[out_len++] = (char)ch;
            prev_space = false;
        }
    }

    while (out_len > 0U && out[out_len - 1U] == ' ')
        out_len--;
    out[out_len] = '\0';
}

static const char *find_case_insensitive(const char *hay, size_t hay_len, const char *needle) {
    size_t needle_len = strlen(needle);
    if (needle_len == 0U || hay_len < needle_len)
        return nullptr;

    for (size_t i = 0; i <= hay_len - needle_len; i++) {
        size_t k = 0;
        while (k < needle_len &&
               tolower((unsigned char)hay[i + k]) == tolower((unsigned char)needle[k])) {
            k++;
        }
        if (k == needle_len)
            return hay + i;
    }
    return nullptr;
}

static bool is_generic_http_title(const char *title) {
    if (title[0] == '\0')
        return true;

    static const char *const PREFIX_WORDS[] = { "Moved", "Found", "Redirect" };
    for (size_t i = 0; i < NV_COUNTOF(PREFIX_WORDS); i++) {
        if (strncasecmp(title, PREFIX_WORDS[i], strlen(PREFIX_WORDS[i])) == 0)
            return true;
    }

    static const char *const ERROR_CODES[] = {
        "301", "302", "307", "308", "400", "401", "403", "404",
    };
    for (size_t i = 0; i < NV_COUNTOF(ERROR_CODES); i++) {
        size_t len = strlen(ERROR_CODES[i]);
        if (strncmp(title, ERROR_CODES[i], len) == 0 && (title[len] == '\0' || title[len] == ' '))
            return true;
    }

    return false;
}

bool nv_extract_http_banner(const char *buf, size_t len, char *out, size_t cap) {
    if (cap == 0U)
        return false;
    out[0] = '\0';

    const char *title_open = find_case_insensitive(buf, len, "<title");
    if (title_open != nullptr) {
        const char *tag_end = memchr(title_open, '>', len - (size_t)(title_open - buf));
        if (tag_end != nullptr) {
            const char *text = tag_end + 1;
            const char *title_close = find_case_insensitive(
                text, len - (size_t)(text - buf), "</title>");
            if (title_close != nullptr && title_close > text) {
                char clean[64] = {};
                nv_sanitize_banner(text, (size_t)(title_close - text), clean, sizeof clean);
                if (!is_generic_http_title(clean)) {
                    snprintf(out, cap, "%.32s", clean);
                    return true;
                }
            }
        }
    }

    /* Fall back to the HTTP Server header when no useful <title> exists. */
    const char *header_end = find_case_insensitive(buf, len, "\r\n\r\n");
    size_t header_len = header_end != nullptr ? (size_t)(header_end - buf) : len;

    const char *line = buf;
    while (line < buf + header_len) {
        const char *nl = memchr(line, '\n', header_len - (size_t)(line - buf));
        size_t line_len = nl != nullptr ? (size_t)(nl - line) : header_len - (size_t)(line - buf);
        if (line_len > 7U && strncasecmp(line, "Server:", 7) == 0) {
            const char *val = line + 7;
            size_t val_len = line_len - 7U;
            while (val_len > 0U && (*val == ' ' || *val == '\t')) {
                val++;
                val_len--;
            }
            nv_sanitize_banner(val, val_len, out, cap);
            return out[0] != '\0';
        }
        if (nl == nullptr)
            break;
        line = nl + 1;
    }

    return false;
}

static size_t build_tls_client_hello(uint8_t *pkt, size_t cap) {
    if (cap < 128U)
        return 0U;

    static constexpr uint8_t CIPHER_SUITES[] = {
        0xc0, 0x2f, 0xc0, 0x30, 0xc0, 0x2b, 0xc0, 0x2c,
        0x00, 0x9c, 0x00, 0x9d, 0xc0, 0x13, 0x00, 0x2f,
    };
    static constexpr uint8_t EXTENSIONS[] = {
        /* supported_groups: x25519, secp256r1, secp384r1 */
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        /* ec_point_formats: uncompressed */
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
        /* signature_algorithms */
        0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a,
        0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x05, 0x01,
    };

    size_t pos = 0;
    pkt[pos++] = TLS_RECORD_HANDSHAKE;
    pkt[pos++] = 0x03U;
    pkt[pos++] = 0x01U;
    size_t record_len_pos = pos;
    pos += 2;

    pkt[pos++] = TLS_HS_CLIENT_HELLO;
    size_t hs_len_pos = pos;
    pos += 3;

    pkt[pos++] = 0x03U; /* TLS 1.2 */
    pkt[pos++] = 0x03U;
    for (uint8_t i = 0; i < 32U; i++)
        pkt[pos++] = (uint8_t)(0x41U + i);

    pkt[pos++] = 0x00U; /* empty session ID */
    pkt[pos++] = 0x00U;
    pkt[pos++] = (uint8_t)sizeof CIPHER_SUITES;
    memcpy(pkt + pos, CIPHER_SUITES, sizeof CIPHER_SUITES);
    pos += sizeof CIPHER_SUITES;

    pkt[pos++] = 0x01U; /* compression: null */
    pkt[pos++] = 0x00U;

    pkt[pos++] = 0x00U;
    pkt[pos++] = (uint8_t)sizeof EXTENSIONS;
    memcpy(pkt + pos, EXTENSIONS, sizeof EXTENSIONS);
    pos += sizeof EXTENSIONS;

    size_t hs_body_len = pos - (hs_len_pos + 3U);
    size_t record_body_len = pos - (record_len_pos + 2U);
    pkt[hs_len_pos]          = (uint8_t)((hs_body_len >> 16U) & 0xffU);
    pkt[hs_len_pos + 1U]     = (uint8_t)((hs_body_len >> 8U) & 0xffU);
    pkt[hs_len_pos + 2U]     = (uint8_t)(hs_body_len & 0xffU);
    pkt[record_len_pos]      = (uint8_t)((record_body_len >> 8U) & 0xffU);
    pkt[record_len_pos + 1U] = (uint8_t)(record_body_len & 0xffU);
    return pos;
}

static size_t read_u16_be(const uint8_t *buf) {
    return ((size_t)buf[0] << 8U) | (size_t)buf[1];
}

static size_t read_u24_be(const uint8_t *buf) {
    return ((size_t)buf[0] << 16U) | ((size_t)buf[1] << 8U) | (size_t)buf[2];
}

bool nv_extract_tls_cn(const uint8_t *raw, size_t raw_len, char *out, size_t cap) {
    if (cap == 0U)
        return false;
    out[0] = '\0';
    if (raw == nullptr)
        return false;

    if (raw_len > BANNER_BUF_CAP)
        raw_len = BANNER_BUF_CAP;

    /* Reassemble handshake payload bytes across TLS record boundaries. */
    uint8_t hs[BANNER_BUF_CAP] = {};
    size_t hs_len = 0;
    size_t pos = 0;
    size_t hdr_end = 0;
    while (!ckd_add(&hdr_end, pos, 5U) && hdr_end <= raw_len && pos < BANNER_BUF_CAP) {
        // NOLINTNEXTLINE(clang-analyzer-security.ArrayBound)
        uint8_t record_type = raw[pos];
        size_t frag_len = read_u16_be(raw + pos + 3U);
        pos = hdr_end;

        size_t rec_end = 0;
        if (ckd_add(&rec_end, pos, frag_len) || rec_end > raw_len)
            frag_len = raw_len - pos;

        if (record_type == TLS_RECORD_HANDSHAKE) {
            size_t copy_len = frag_len;
            if (copy_len > sizeof hs - hs_len)
                copy_len = sizeof hs - hs_len;
            memcpy(hs + hs_len, raw + pos, copy_len);
            hs_len += copy_len;
        }
        pos += frag_len;
    }

    /* Locate the Certificate handshake message and scan the leaf cert for Subject CN. */
    pos = 0;
    while (!ckd_add(&hdr_end, pos, 4U) && hdr_end <= hs_len) {
        uint8_t hs_type = hs[pos];
        size_t msg_len = read_u24_be(hs + pos + 1U);
        pos = hdr_end;

        if (hs_type == TLS_HS_CERTIFICATE) {
            size_t start = 0;
            if (ckd_add(&start, pos, 6U) || start > hs_len)
                return false;

            size_t cert_len = read_u24_be(hs + pos + 3U);
            size_t end = 0;
            if (ckd_add(&end, start, cert_len) || end > hs_len)
                end = hs_len;

            size_t msg_end = 0;
            if (msg_len > 0U && !ckd_add(&msg_end, pos, msg_len) && msg_end < end)
                end = msg_end;

            static constexpr uint8_t OID_COMMON_NAME[5] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
            bool found = false;
            size_t min_end = 0;
            for (size_t i = start; !ckd_add(&min_end, i, 8U) && min_end <= end; i++) {
                if (memcmp(hs + i, OID_COMMON_NAME, sizeof OID_COMMON_NAME) != 0)
                    continue;
                uint8_t tag = hs[i + 5U];
                uint8_t val_len = hs[i + 6U];
                bool is_string_tag = (tag == 0x0cU || tag == 0x13U || tag == 0x14U || tag == 0x16U);
                if (!is_string_tag || val_len < 1U || val_len > 64U)
                    continue;

                size_t attr_end = 0;
                if (ckd_add(&attr_end, i, 7U + (size_t)val_len) || attr_end > end)
                    continue;

                /* Subject CN follows Issuer CN, so keep updating with the latest match. */
                nv_sanitize_banner((const char *)(hs + i + 7U), val_len, out, cap);
                if (out[0] != '\0')
                    found = true;
            }
            return found;
        }

        size_t next_pos = 0;
        if (ckd_add(&next_pos, pos, msg_len) || next_pos > hs_len)
            break;
        pos = next_pos;
    }

    return false;
}

static void extract_banner(const struct port_spec *spec, const uint8_t *buf, size_t len,
                           char *out, size_t cap) {
    out[0] = '\0';
    if (len == 0U)
        return;

    switch (spec->kind) {
    case PROBE_GREETING: {
        const char *text = (const char *)buf;
        size_t line_len = len;
        const char *nl = memchr(text, '\n', line_len);
        if (nl != nullptr)
            line_len = (size_t)(nl - text);
        if (line_len > 0U && text[line_len - 1U] == '\r')
            line_len--;

        if (spec->port == 22) {
            if (line_len > 8U && strncmp(text, "SSH-2.0-", 8) == 0) {
                text += 8;
                line_len -= 8U;
            } else if (line_len > 9U && strncmp(text, "SSH-1.99-", 9) == 0) {
                text += 9;
                line_len -= 9U;
            }
            const char *space = memchr(text, ' ', line_len);
            if (space != nullptr)
                line_len = (size_t)(space - text);
        }
        nv_sanitize_banner(text, line_len, out, cap);
        break;
    }
    case PROBE_HTTP:
        (void)nv_extract_http_banner((const char *)buf, len, out, cap);
        break;
    case PROBE_TLS_CERT:
        (void)nv_extract_tls_cn(buf, len, out, cap);
        break;
    case PROBE_PORT_ONLY:
        break;
    }
}

/* ---------- Non-blocking TCP port & banner probing ---------- */

static void queue_open_port(struct probe_state *state, int host_idx, size_t port_idx, int fd) {
    const struct port_spec *spec = &COMMON_PORTS[port_idx];
    struct probed_host *host = &state->hosts[host_idx];

    if (spec->kind == PROBE_PORT_ONLY || state->banner_count >= MAX_BANNER_SOCKETS) {
        close(fd);
        append_service(host->svc, sizeof host->svc, spec->name, nullptr);
        return;
    }

    struct banner_socket *bsock = &state->banners[state->banner_count++];
    bsock->fd = fd;
    bsock->host_idx = host_idx;
    bsock->port_idx = port_idx;
    bsock->len = 0;

    if (spec->kind == PROBE_HTTP) {
        char req[128] = {};
        int req_len = snprintf(req, sizeof req,
                               "GET / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
                               host->ip_text);
        if (req_len > 0)
            (void)send(fd, req, (size_t)req_len, MSG_DONTWAIT | MSG_NOSIGNAL);
    } else if (spec->kind == PROBE_TLS_CERT) {
        uint8_t hello[128] = {};
        size_t hello_len = build_tls_client_hello(hello, sizeof hello);
        if (hello_len > 0U)
            (void)send(fd, hello, hello_len, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
}

static void flush_connect_batch(struct probe_state *state, struct pollfd *fds,
                                const int *host_idxs, const size_t *port_idxs,
                                int *batch_count) {
    int total = *batch_count;
    if (total == 0)
        return;

    long deadline = nv_now_ms() + CONNECT_TIMEOUT_MS;
    int pending = total;
    constexpr unsigned READY_MASK = (unsigned)POLLOUT | (unsigned)POLLERR | (unsigned)POLLHUP;

    while (pending > 0) {
        long remaining = deadline - nv_now_ms();
        if (remaining <= 0)
            break;
        if (poll(fds, (nfds_t)total, (int)remaining) <= 0)
            break;

        for (int i = 0; i < total; i++) {
            if (fds[i].fd < 0 || (((unsigned)fds[i].revents) & READY_MASK) == 0U)
                continue;

            int sock_err = 0;
            socklen_t err_len = sizeof sock_err;
            getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR, &sock_err, &err_len);

            if (sock_err == 0)
                queue_open_port(state, host_idxs[i], port_idxs[i], fds[i].fd);
            else
                close(fds[i].fd);

            fds[i].fd = -1;
            pending--;
        }
    }

    for (int i = 0; i < total; i++) {
        if (fds[i].fd >= 0)
            close(fds[i].fd);
    }
    *batch_count = 0;
}

static bool banner_is_complete(const struct banner_socket *bsock) {
    enum probe_kind kind = COMMON_PORTS[bsock->port_idx].kind;
    if (kind == PROBE_GREETING)
        return memchr(bsock->buf, '\n', bsock->len) != nullptr;
    if (kind == PROBE_HTTP)
        return find_case_insensitive((const char *)bsock->buf, bsock->len, "</title>") != nullptr;
    if (kind == PROBE_TLS_CERT) {
        char cn[40] = {};
        return nv_extract_tls_cn(bsock->buf, bsock->len, cn, sizeof cn);
    }
    return true;
}

static void drain_banners(struct probe_state *state) {
    if (state->banner_count == 0)
        return;

    struct pollfd fds[MAX_BANNER_SOCKETS] = {};
    int active = state->banner_count;
    for (int i = 0; i < state->banner_count; i++)
        fds[i] = (struct pollfd){ .fd = state->banners[i].fd, .events = POLLIN };

    long deadline = nv_now_ms() + BANNER_TIMEOUT_MS;
    constexpr unsigned READ_MASK = (unsigned)POLLIN | (unsigned)POLLERR | (unsigned)POLLHUP;

    while (active > 0) {
        long remaining = deadline - nv_now_ms();
        if (remaining <= 0)
            break;
        if (poll(fds, (nfds_t)state->banner_count, (int)remaining) <= 0)
            break;

        for (int i = 0; i < state->banner_count; i++) {
            if (fds[i].fd < 0 || (((unsigned)fds[i].revents) & READ_MASK) == 0U)
                continue;

            struct banner_socket *bsock = &state->banners[i];
            bool done = false;

            if (bsock->len < BANNER_BUF_CAP) {
                ssize_t got = recv(bsock->fd, bsock->buf + bsock->len,
                                   BANNER_BUF_CAP - bsock->len, MSG_DONTWAIT);
                if (got > 0)
                    bsock->len += (size_t)got;
                else if (got == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
                    done = true;
            } else {
                done = true;
            }

            if (!done && banner_is_complete(bsock))
                done = true;

            if (done) {
                close(bsock->fd);
                bsock->fd = -1;
                fds[i].fd = -1;
                active--;
            }
        }
    }

    for (int i = 0; i < state->banner_count; i++) {
        struct banner_socket *bsock = &state->banners[i];
        if (bsock->fd >= 0) {
            close(bsock->fd);
            bsock->fd = -1;
        }
        const struct port_spec *spec = &COMMON_PORTS[bsock->port_idx];
        char banner[BANNER_TEXT_MAX] = {};
        extract_banner(spec, bsock->buf, bsock->len, banner, sizeof banner);
        struct probed_host *host = &state->hosts[bsock->host_idx];
        append_service(host->svc, sizeof host->svc, spec->name, banner);
    }

    state->banner_count = 0;
}

static void probe_all_ports(struct probe_state *state) {
    if (state->host_count == 0)
        return;

    nv_raise_nofile_limit(NOFILE_CAP);

    struct pollfd fds[CONNECT_BATCH_SIZE] = {};
    int host_idxs[CONNECT_BATCH_SIZE] = {};
    size_t port_idxs[CONNECT_BATCH_SIZE] = {};
    int batch_count = 0;

    for (int h = 0; h < state->host_count; h++) {
        struct in_addr ip_addr = { .s_addr = htonl(state->hosts[h].ip) };
        for (size_t p = 0; p < COMMON_PORT_COUNT; p++) {
            int sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            if (sock < 0)
                continue;

            struct sockaddr_in addr = {
                .sin_family = AF_INET,
                .sin_port = htons(COMMON_PORTS[p].port),
                .sin_addr = ip_addr,
            };

            int rc = connect(sock, (const struct sockaddr *)&addr, sizeof addr);
            if (rc == 0) {
                queue_open_port(state, h, p, sock);
            } else if (errno == EINPROGRESS) {
                fds[batch_count] = (struct pollfd){ .fd = sock, .events = POLLOUT };
                host_idxs[batch_count] = h;
                port_idxs[batch_count] = p;
                batch_count++;
                if (batch_count == CONNECT_BATCH_SIZE)
                    flush_connect_batch(state, fds, host_idxs, port_idxs, &batch_count);
            } else {
                close(sock);
            }

            if (state->banner_count >= MAX_BANNER_SOCKETS - 16) {
                flush_connect_batch(state, fds, host_idxs, port_idxs, &batch_count);
                drain_banners(state);
            }
        }
    }

    flush_connect_batch(state, fds, host_idxs, port_idxs, &batch_count);
    drain_banners(state);
}

static void collect_unique_hosts(struct probe_state *state,
                                 const struct nv_host *hosts, int host_count) {
    for (int h = 0; h < host_count; h++) {
        bool seen = false;
        for (int i = 0; i < state->host_count; i++) {
            if (state->hosts[i].ip == hosts[h].ip) {
                seen = true;
                break;
            }
        }
        if (seen || state->host_count >= MAX_UNIQUE_IPS)
            continue;

        struct probed_host *entry = &state->hosts[state->host_count++];
        entry->ip = hosts[h].ip;
        (void)nv_ipstr(hosts[h].ip, entry->ip_text);
        entry->svc[0] = '\0';
    }
}

static void apply_enrichment_results(const struct avahi_cache *avahi,
                                     const struct probe_state *probes,
                                     struct nv_host *hosts, int host_count) {
    for (int h = 0; h < host_count; h++) {
        struct nv_host *host = &hosts[h];
        char ip_buf[NV_IP_STR_MAX] = {};
        (void)nv_ipstr(host->ip, ip_buf);

        char services[NV_SVC_MAX] = {};
        if (avahi != nullptr) {
            for (int i = 0; i < avahi->count; i++) {
                if (strcmp(avahi->entries[i].ip, ip_buf) != 0)
                    continue;
                if (strcmp(host->name, "-") == 0 && avahi->entries[i].host[0] != '\0')
                    snprintf(host->name, sizeof host->name, "%.127s", avahi->entries[i].host);
                nv_merge_services(services, sizeof services, avahi->entries[i].svc);
            }
        }
        if (probes != nullptr) {
            for (int i = 0; i < probes->host_count; i++) {
                if (probes->hosts[i].ip == host->ip)
                    nv_merge_services(services, sizeof services, probes->hosts[i].svc);
            }
        }

        snprintf(host->svc, sizeof host->svc, "%s", services[0] != '\0' ? services : "-");
    }
}

void nv_enrich_avahi_timeout(struct nv_host *hosts, int host_count, int timeout_ms) {
    if (hosts == nullptr || host_count <= 0)
        return;

    struct avahi_cache *avahi = calloc(1, sizeof *avahi);
    if (avahi == nullptr)
        return;

    load_avahi(avahi, timeout_ms);
    apply_enrichment_results(avahi, nullptr, hosts, host_count);
    free(avahi);
}

void nv_enrich(struct nv_host *hosts, int host_count, const struct nv_opts *opts) {
    for (int h = 0; h < host_count; h++) {
        if (hosts[h].vendor[0] == '\0')
            snprintf(hosts[h].vendor, sizeof hosts[h].vendor, "-");
        if (hosts[h].svc[0] == '\0')
            snprintf(hosts[h].svc, sizeof hosts[h].svc, "-");
    }

    bool run_avahi = !opts->no_avahi && !opts->no_probe;
    bool run_ports = !opts->no_ports && !opts->no_probe;

    struct avahi_cache *avahi = nullptr;
    if (run_avahi) {
        avahi = calloc(1, sizeof *avahi);
        if (avahi != nullptr)
            load_avahi(avahi, AVAHI_TIMEOUT_MS);
    }

    struct probe_state *probes = nullptr;
    if (run_ports) {
        probes = calloc(1, sizeof *probes);
        if (probes != nullptr) {
            collect_unique_hosts(probes, hosts, host_count);
            probe_all_ports(probes);
        }
    }

    apply_enrichment_results(avahi, probes, hosts, host_count);

    if (!opts->no_vendor) {
        nv_resolve_oui_file(find_oui_file(), hosts, host_count);
    } else {
        for (int h = 0; h < host_count; h++)
            snprintf(hosts[h].vendor, sizeof hosts[h].vendor, "-");
    }

    free(probes);
    free(avahi);
}
