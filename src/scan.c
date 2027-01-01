#include "netvis.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static constexpr int PROBE_BATCH_SIZE     = 800;
static constexpr int PROBE_TIMEOUT_MS     = 1'200;
static constexpr int SUBNET_HOST_CAP      = 4'096;
static constexpr uint32_t ARP_COMPLETE    = 0x2U;
static constexpr int ARPHRD_ETHER_TYPE    = 1;
static constexpr unsigned long NOFILE_CAP = 4'096;

static constexpr uint16_t DNS_PORT        = 53U;
static constexpr int DNS_MAX_SERVERS      = 3;
static constexpr int DNS_BATCH_SIZE       = 64;
static constexpr int DNS_BATCH_TIMEOUT_MS = 1'000;
static constexpr int DNS_TOTAL_TIMEOUT_MS = 4'000;
static constexpr size_t DNS_MAX_PKT       = 512U;
static constexpr int DNS_MAX_JUMPS        = 16;

struct discovered_host {
    uint32_t ip;
    char mac[NV_MAC_MAX];
};

struct host_set {
    struct discovered_host entries[SUBNET_HOST_CAP];
    int count;
};

static void host_set_add(struct host_set *set, uint32_t ip, const char *mac) {
    for (int i = 0; i < set->count; i++) {
        if (set->entries[i].ip == ip) {
            if (strcmp(set->entries[i].mac, "-") == 0)
                snprintf(set->entries[i].mac, sizeof set->entries[i].mac, "%.17s", mac);
            return;
        }
    }
    if (set->count >= SUBNET_HOST_CAP)
        return;

    struct discovered_host *entry = &set->entries[set->count++];
    entry->ip = ip;
    snprintf(entry->mac, sizeof entry->mac, "%.17s", mac);
}

/* Read Ethernet/Wi-Fi MAC from sysfs; skips virtual L3 interfaces (e.g. WireGuard). */
static void read_local_mac(const char *iface, char out[static NV_MAC_MAX]) {
    snprintf(out, NV_MAC_MAX, "-");

    char path[128] = {};
    snprintf(path, sizeof path, "/sys/class/net/%.31s/type", iface);
    FILE *type_file = fopen(path, "r");
    if (type_file == nullptr)
        return;

    char type_line[32] = {};
    bool is_ethernet = false;
    if (fgets(type_line, sizeof type_line, type_file) != nullptr) {
        nv_trim_eol(type_line, sizeof type_line);
        int if_type = 0;
        is_ethernet = nv_parse_int_range(type_line, 0, 65'535, &if_type) &&
                      (if_type == ARPHRD_ETHER_TYPE);
    }
    fclose(type_file);
    if (!is_ethernet)
        return;

    snprintf(path, sizeof path, "/sys/class/net/%.31s/address", iface);
    FILE *addr_file = fopen(path, "r");
    if (addr_file == nullptr)
        return;

    char line[64] = {};
    if (fgets(line, sizeof line, addr_file) != nullptr) {
        nv_trim_eol(line, sizeof line);
        if (line[0] != '\0' && strcmp(line, "00:00:00:00:00:00") != 0)
            snprintf(out, NV_MAC_MAX, "%.17s", line);
    }
    fclose(addr_file);
}

static void flush_probe_batch(struct pollfd *fds, const uint32_t *ips,
                              int *count, struct host_set *set) {
    int total = *count;
    if (total == 0)
        return;

    long deadline = nv_now_ms() + PROBE_TIMEOUT_MS;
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

            /* Connected or actively refused means the remote IP stack responded. */
            if (sock_err == 0 || sock_err == ECONNREFUSED)
                host_set_add(set, ips[i], "-");

            close(fds[i].fd);
            fds[i].fd = -1;
            pending--;
        }
    }

    for (int i = 0; i < total; i++) {
        if (fds[i].fd >= 0)
            close(fds[i].fd);
    }
    *count = 0;
}

void nv_subnet_host_range(uint32_t net, int prefix_len,
                          uint32_t *first_out, uint32_t *last_out) {
    uint32_t mask = nv_prefix_mask(prefix_len);
    uint32_t base = net & mask;
    uint32_t bcast = base | ~mask;
    if (prefix_len >= 31) {
        *first_out = base;
        *last_out = bcast;
    } else {
        *first_out = base + 1U;
        *last_out = bcast - 1U;
    }
}

static void probe_subnet_tcp(uint32_t net, int prefix_len, uint32_t self_ip,
                             struct host_set *set) {
    static constexpr uint16_t LIVENESS_PORTS[] = { 80, 443, 22 };
    struct pollfd fds[PROBE_BATCH_SIZE] = {};
    uint32_t ips[PROBE_BATCH_SIZE] = {};
    int batch_count = 0;

    uint32_t first = 0U;
    uint32_t last = 0U;
    nv_subnet_host_range(net, prefix_len, &first, &last);

    for (uint32_t ip = first; ip <= last; ip++) {
        if (ip != self_ip) {
            for (size_t p = 0; p < NV_COUNTOF(LIVENESS_PORTS); p++) {
                int sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
                if (sock < 0)
                    continue;

                struct sockaddr_in addr = {
                    .sin_family = AF_INET,
                    .sin_port = htons(LIVENESS_PORTS[p]),
                    .sin_addr.s_addr = htonl(ip),
                };

                if (connect(sock, (const struct sockaddr *)&addr, sizeof addr) == 0 ||
                    errno == ECONNREFUSED) {
                    host_set_add(set, ip, "-");
                    close(sock);
                } else if (errno == EINPROGRESS) {
                    fds[batch_count] = (struct pollfd){ .fd = sock, .events = POLLOUT };
                    ips[batch_count] = ip;
                    batch_count++;
                    if (batch_count == PROBE_BATCH_SIZE)
                        flush_probe_batch(fds, ips, &batch_count, set);
                } else {
                    close(sock);
                }
            }
        }
        if (ip == 0xffff'ffffU)
            break;
    }

    flush_probe_batch(fds, ips, &batch_count, set);
}

static void read_arp_entries(const char *iface, uint32_t net, uint32_t mask,
                             struct host_set *set) {
    FILE *file = fopen("/proc/net/arp", "r");
    if (file == nullptr)
        return;

    char line[256] = {};
    if (fgets(line, sizeof line, file) != nullptr) {
        while (fgets(line, sizeof line, file) != nullptr) {
            char ip_text[64] = {};
            char hw_type[64] = {};
            char flags_hex[64] = {};
            char mac[64] = {};
            char mask_text[64] = {};
            char dev[64] = {};

            int fields = sscanf(line, "%63s %63s %63s %63s %63s %63s",
                                ip_text, hw_type, flags_hex, mac, mask_text, dev);
            if (fields != 6 || strcmp(dev, iface) != 0)
                continue;

            uint32_t flags = 0U;
            if (!nv_parse_u32_base(flags_hex, 16, &flags) || (flags & ARP_COMPLETE) == 0U)
                continue;

            struct in_addr addr = {};
            if (inet_pton(AF_INET, ip_text, &addr) != 1)
                continue;

            uint32_t ip = ntohl(addr.s_addr);
            if ((ip & mask) == net)
                host_set_add(set, ip, mac);
        }
    }

    fclose(file);
}

static bool is_valid_hostname(const char *text) {
    if (text == nullptr || text[0] == '\0')
        return false;
    for (const char *p = text; *p != '\0'; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch < 0x21U || ch > 0x7eU)
            return false;
    }
    return true;
}

static uint16_t dns_read_u16(const uint8_t *buf) {
    return (uint16_t)(((unsigned)buf[0] << 8U) | (unsigned)buf[1]);
}

static void dns_write_u16(uint8_t *buf, uint16_t val) {
    buf[0] = (uint8_t)(((unsigned)val >> 8U) & 0xffU);
    buf[1] = (uint8_t)((unsigned)val & 0xffU);
}

static bool dns_skip_name(const uint8_t *pkt, size_t len, size_t pos, size_t *next_out) {
    while (pos < len) {
        uint8_t label = pkt[pos];
        if (label == 0U) {
            *next_out = pos + 1U;
            return true;
        }
        if ((label & 0xc0U) == 0xc0U) {
            if (pos + 2U > len)
                return false;
            *next_out = pos + 2U;
            return true;
        }
        if ((label & 0xc0U) != 0U)
            return false;
        size_t step = (size_t)label + 1U;
        if (step > len - pos)
            return false;
        pos += step;
    }
    return false;
}

static bool dns_decode_name(const uint8_t *pkt, size_t len, size_t pos,
                            char *out, size_t cap) {
    if (cap == 0U)
        return false;
    out[0] = '\0';

    size_t out_len = 0U;
    int jumps = 0;

    while (pos < len) {
        uint8_t label = pkt[pos];
        if (label == 0U) {
            if (out_len > 0U && out[out_len - 1U] == '.')
                out_len--;
            out[out_len] = '\0';
            return is_valid_hostname(out);
        }
        if ((label & 0xc0U) == 0xc0U) {
            if (pos + 2U > len || jumps >= DNS_MAX_JUMPS)
                return false;
            size_t target = (((size_t)label & 0x3fU) << 8U) | (size_t)pkt[pos + 1U];
            if (target >= len)
                return false;
            pos = target;
            jumps++;
            continue;
        }
        if ((label & 0xc0U) != 0U)
            return false;
        if (pos + 1U + (size_t)label > len)
            return false;

        if (out_len > 0U) {
            if (out_len >= cap - 1U)
                return false;
            out[out_len++] = '.';
        }
        for (size_t i = 0; i < (size_t)label; i++) {
            unsigned char ch = pkt[pos + 1U + i];
            if (ch < 0x21U || ch > 0x7eU)
                return false;
            if (out_len >= cap - 1U)
                return false;
            out[out_len++] = (char)ch;
        }
        pos += 1U + (size_t)label;
    }

    return false;
}

size_t nv_dns_build_ptr_query(uint32_t host_ip, uint16_t txid, uint8_t *out, size_t cap) {
    if (out == nullptr || cap < 64U)
        return 0U;

    char qname[64] = {};
    int qlen = snprintf(qname, sizeof qname, "%u.%u.%u.%u.in-addr.arpa",
                        host_ip & 0xffU,
                        (host_ip >> 8U) & 0xffU,
                        (host_ip >> 16U) & 0xffU,
                        (host_ip >> 24U) & 0xffU);
    if (qlen <= 0)
        return 0U;

    memset(out, 0, 12U);
    dns_write_u16(out, txid);
    dns_write_u16(out + 2U, 0x0100U); /* standard query, RD=1 */
    dns_write_u16(out + 4U, 1U);      /* QDCOUNT=1 */

    size_t pos = 12U;
    const char *cur = qname;
    while (*cur != '\0') {
        const char *dot = strchr(cur, '.');
        size_t label_len = dot != nullptr ? (size_t)(dot - cur) : strlen(cur);
        if (label_len == 0U || label_len > 63U || pos + 1U + label_len + 5U > cap)
            return 0U;
        out[pos++] = (uint8_t)label_len;
        memcpy(out + pos, cur, label_len);
        pos += label_len;
        if (dot == nullptr)
            break;
        cur = dot + 1;
    }
    out[pos++] = 0U;
    dns_write_u16(out + pos, 12U); /* QTYPE=PTR */
    pos += 2U;
    dns_write_u16(out + pos, 1U);  /* QCLASS=IN */
    pos += 2U;
    return pos;
}

enum nv_dns_status nv_dns_parse_ptr_response(const uint8_t *pkt, size_t len,
                                             uint16_t expected_txid,
                                             char *out, size_t cap) {
    if (cap == 0U)
        return NV_DNS_ERROR;
    out[0] = '\0';
    if (pkt == nullptr || len < 12U)
        return NV_DNS_ERROR;

    uint16_t txid = dns_read_u16(pkt);
    uint16_t flags = dns_read_u16(pkt + 2U);
    if (txid != expected_txid || (flags & 0x8000U) == 0U)
        return NV_DNS_ERROR;

    uint16_t rcode = (uint16_t)(flags & 0x000fU);
    if (rcode == 3U)
        return NV_DNS_NXDOMAIN;
    if (rcode != 0U)
        return NV_DNS_ERROR;

    uint16_t qdcount = dns_read_u16(pkt + 4U);
    uint16_t ancount = dns_read_u16(pkt + 6U);
    size_t pos = 12U;

    for (uint16_t q = 0; q < qdcount; q++) {
        if (!dns_skip_name(pkt, len, pos, &pos) || pos + 4U > len)
            return NV_DNS_ERROR;
        pos += 4U;
    }

    for (uint16_t a = 0; a < ancount; a++) {
        if (!dns_skip_name(pkt, len, pos, &pos) || pos + 10U > len)
            return NV_DNS_ERROR;

        uint16_t rr_type = dns_read_u16(pkt + pos);
        uint16_t rr_class = dns_read_u16(pkt + pos + 2U);
        uint16_t rdlen = dns_read_u16(pkt + pos + 8U);
        pos += 10U;

        if ((size_t)rdlen > len - pos)
            return NV_DNS_ERROR;

        if (rr_type == 12U && rr_class == 1U) {
            if (dns_decode_name(pkt, len, pos, out, cap))
                return NV_DNS_OK;
            out[0] = '\0';
        }
        pos += (size_t)rdlen;
    }

    return NV_DNS_NXDOMAIN;
}

void nv_load_etc_hosts(const char *path, struct nv_host *hosts, int host_count) {
    if (path == nullptr || hosts == nullptr || host_count <= 0)
        return;

    FILE *file = fopen(path, "r");
    if (file == nullptr)
        return;

    char line[1024] = {};
    while (fgets(line, sizeof line, file) != nullptr) {
        char *comment = strchr(line, '#');
        if (comment != nullptr)
            *comment = '\0';
        nv_trim_eol(line, sizeof line);

        char *p = line;
        while (*p != '\0' && isspace((unsigned char)*p) != 0)
            p++;
        if (*p == '\0')
            continue;

        char *ip_tok = p;
        while (*p != '\0' && isspace((unsigned char)*p) == 0)
            p++;
        if (*p == '\0')
            continue;
        *p++ = '\0';

        while (*p != '\0' && isspace((unsigned char)*p) != 0)
            p++;
        if (*p == '\0')
            continue;

        char *name_tok = p;
        while (*p != '\0' && isspace((unsigned char)*p) == 0)
            p++;
        *p = '\0';

        if (!is_valid_hostname(name_tok))
            continue;

        struct in_addr addr = {};
        if (inet_pton(AF_INET, ip_tok, &addr) != 1)
            continue;
        uint32_t ip = ntohl(addr.s_addr);

        for (int i = 0; i < host_count; i++) {
            if (hosts[i].ip == ip && strcmp(hosts[i].name, "-") == 0)
                snprintf(hosts[i].name, sizeof hosts[i].name, "%.255s", name_tok);
        }
    }

    fclose(file);
}

struct dns_target {
    uint32_t ip;
    char name[NV_NAME_MAX];
    bool done;
};

static int dns_collect_targets(const struct nv_host *hosts, int host_count,
                               struct dns_target *targets) {
    int count = 0;
    for (int h = 0; h < host_count; h++) {
        if (strcmp(hosts[h].name, "-") != 0)
            continue;
        bool seen = false;
        for (int i = 0; i < count; i++) {
            if (targets[i].ip == hosts[h].ip) {
                seen = true;
                break;
            }
        }
        if (seen)
            continue;
        targets[count].ip = hosts[h].ip;
        targets[count].name[0] = '\0';
        targets[count].done = false;
        count++;
    }
    return count;
}

static void dns_apply_targets(struct nv_host *hosts, int host_count,
                              const struct dns_target *targets, int target_count) {
    for (int h = 0; h < host_count; h++) {
        if (strcmp(hosts[h].name, "-") != 0)
            continue;
        for (int i = 0; i < target_count; i++) {
            if (targets[i].ip == hosts[h].ip && targets[i].name[0] != '\0') {
                snprintf(hosts[h].name, sizeof hosts[h].name, "%.255s", targets[i].name);
                break;
            }
        }
    }
}

static int dns_open_server_socket(const char *server_ip, uint16_t port) {
    struct sockaddr_storage ss = {};
    socklen_t ss_len = 0;
    int family = 0;

    struct sockaddr_in addr4 = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
    };
    struct sockaddr_in6 addr6 = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(port),
    };

    if (inet_pton(AF_INET, server_ip, &addr4.sin_addr) == 1) {
        family = AF_INET;
        memcpy(&ss, &addr4, sizeof addr4);
        ss_len = sizeof addr4;
    } else if (inet_pton(AF_INET6, server_ip, &addr6.sin6_addr) == 1) {
        family = AF_INET6;
        memcpy(&ss, &addr6, sizeof addr6);
        ss_len = sizeof addr6;
    } else {
        return -1;
    }

    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;

    if (connect(fd, (const struct sockaddr *)&ss, ss_len) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void dns_query_targets_on_server(const char *server_ip, uint16_t port,
                                        struct dns_target *targets, int target_count,
                                        long total_deadline, int batch_timeout_ms) {
    if (target_count == 0 || nv_now_ms() >= total_deadline)
        return;

    int fd = dns_open_server_socket(server_ip, port);
    if (fd < 0)
        return;

    uint16_t txid_seq = (uint16_t)((unsigned)getpid() ^ 0x5a3cU);
    int idx = 0;
    bool server_failed = false;

    while (idx < target_count && !server_failed) {
        long now = nv_now_ms();
        if (now >= total_deadline)
            break;

        int slot_target[DNS_BATCH_SIZE] = {};
        uint16_t slot_txid[DNS_BATCH_SIZE] = {};
        bool slot_pending[DNS_BATCH_SIZE] = {};
        int batch_len = 0;
        int pending = 0;

        while (idx < target_count && batch_len < DNS_BATCH_SIZE) {
            if (targets[idx].done) {
                idx++;
                continue;
            }
            uint8_t query[DNS_MAX_PKT] = {};
            uint16_t txid = txid_seq++;
            size_t qlen = nv_dns_build_ptr_query(targets[idx].ip, txid, query, sizeof query);
            if (qlen == 0U) {
                targets[idx].done = true;
                idx++;
                continue;
            }

            ssize_t sent = send(fd, query, qlen, MSG_DONTWAIT);
            if (sent < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    server_failed = true;
                    break;
                }
                break;
            }

            slot_target[batch_len] = idx;
            slot_txid[batch_len] = txid;
            slot_pending[batch_len] = true;
            batch_len++;
            pending++;
            idx++;
        }

        if (pending == 0 || server_failed)
            break;

        long batch_deadline = nv_now_ms() + (long)batch_timeout_ms;
        long deadline = batch_deadline < total_deadline ? batch_deadline : total_deadline;

        while (pending > 0 && !server_failed) {
            long remaining = deadline - nv_now_ms();
            if (remaining <= 0)
                break;

            struct pollfd pfd = { .fd = fd, .events = POLLIN };
            int prc = poll(&pfd, 1U, (int)remaining);
            if (prc < 0) {
                if (errno == EINTR)
                    continue;
                server_failed = true;
                break;
            }
            if (prc == 0)
                break;

            if ((((unsigned)pfd.revents) & ((unsigned)POLLERR | (unsigned)POLLHUP)) != 0U) {
                server_failed = true;
                break;
            }

            while (pending > 0) {
                uint8_t resp[DNS_MAX_PKT] = {};
                ssize_t got = recv(fd, resp, sizeof resp, MSG_DONTWAIT);
                if (got < 0) {
                    if (errno == EINTR)
                        continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        break;
                    server_failed = true;
                    break;
                }
                if (got < 12)
                    continue;

                uint16_t resp_txid = dns_read_u16(resp);
                for (int s = 0; s < batch_len; s++) {
                    if (!slot_pending[s] || slot_txid[s] != resp_txid)
                        continue;

                    char name[NV_NAME_MAX] = {};
                    enum nv_dns_status st = nv_dns_parse_ptr_response(
                        resp, (size_t)got, resp_txid, name, sizeof name);
                    if (st == NV_DNS_OK) {
                        snprintf(targets[slot_target[s]].name,
                                 sizeof targets[slot_target[s]].name, "%.255s", name);
                        targets[slot_target[s]].done = true;
                        slot_pending[s] = false;
                        pending--;
                    } else if (st == NV_DNS_NXDOMAIN) {
                        targets[slot_target[s]].done = true;
                        slot_pending[s] = false;
                        pending--;
                    }
                    break;
                }
            }
        }
    }

    close(fd);
}

void nv_dns_resolve_server(const char *server_ip, uint16_t port,
                           struct nv_host *hosts, int host_count, int timeout_ms) {
    if (server_ip == nullptr || hosts == nullptr || host_count <= 0 || timeout_ms <= 0)
        return;

    struct dns_target *targets = calloc((size_t)host_count, sizeof *targets);
    if (targets == nullptr)
        return;

    int target_count = dns_collect_targets(hosts, host_count, targets);
    if (target_count > 0) {
        long deadline = nv_now_ms() + (long)timeout_ms;
        dns_query_targets_on_server(server_ip, port, targets, target_count,
                                    deadline, timeout_ms);
        dns_apply_targets(hosts, host_count, targets, target_count);
    }

    free(targets);
}

static int read_resolv_servers(char servers[static DNS_MAX_SERVERS][64]) {
    FILE *file = fopen("/etc/resolv.conf", "r");
    if (file == nullptr)
        return 0;

    int count = 0;
    char line[512] = {};
    while (fgets(line, sizeof line, file) != nullptr && count < DNS_MAX_SERVERS) {
        char *comment = strpbrk(line, "#;");
        if (comment != nullptr)
            *comment = '\0';
        nv_trim_eol(line, sizeof line);

        char *p = line;
        while (*p != '\0' && isspace((unsigned char)*p) != 0)
            p++;
        if (strncmp(p, "nameserver", 10) != 0 || isspace((unsigned char)p[10]) == 0)
            continue;

        p += 10;
        while (*p != '\0' && isspace((unsigned char)*p) != 0)
            p++;
        if (*p == '\0')
            continue;

        char *end = p;
        while (*end != '\0' && isspace((unsigned char)*end) == 0)
            end++;
        *end = '\0';

        snprintf(servers[count], 64U, "%.63s", p);
        count++;
    }

    fclose(file);
    return count;
}

static void resolve_hosts_dns(struct nv_host *hosts, int host_count, bool allow_network) {
    nv_load_etc_hosts("/etc/hosts", hosts, host_count);
    if (!allow_network || host_count <= 0)
        return;

    char servers[DNS_MAX_SERVERS][64] = {};
    int server_count = read_resolv_servers(servers);
    if (server_count == 0)
        return;

    struct dns_target *targets = calloc((size_t)host_count, sizeof *targets);
    if (targets == nullptr)
        return;

    int target_count = dns_collect_targets(hosts, host_count, targets);
    if (target_count > 0) {
        long total_deadline = nv_now_ms() + DNS_TOTAL_TIMEOUT_MS;
        for (int s = 0; s < server_count; s++) {
            if (nv_now_ms() >= total_deadline)
                break;
            dns_query_targets_on_server(servers[s], DNS_PORT, targets, target_count,
                                        total_deadline, DNS_BATCH_TIMEOUT_MS);
        }
        dns_apply_targets(hosts, host_count, targets, target_count);
    }

    free(targets);
}

int nv_scan(const struct nv_subnet *subs, int sub_count, const struct nv_opts *opts,
            struct nv_host *out, int max_hosts) {
    nv_raise_nofile_limit(NOFILE_CAP);

    struct host_set *set = calloc(1, sizeof *set);
    if (set == nullptr) {
        perror("netvis: calloc");
        return 0;
    }

    int host_count = 0;
    for (int sub_idx = 0; sub_idx < sub_count; sub_idx++) {
        const struct nv_subnet *sub = &subs[sub_idx];
        if (sub->kind == NV_KIND_NONE)
            continue;

        set->count = 0;
        uint32_t mask = nv_prefix_mask(sub->prefix_len);

        if (sub->self_ip != 0U && (sub->self_ip & mask) == sub->net) {
            char local_mac[NV_MAC_MAX] = {};
            read_local_mac(sub->iface, local_mac);
            host_set_add(set, sub->self_ip, local_mac);
        }

        if (!opts->no_probe) {
            uint64_t subnet_size = (uint64_t)(~mask) + 1ULL;
            if (subnet_size > (uint64_t)opts->max_hosts) {
                char net_buf[NV_IP_STR_MAX] = {};
                fprintf(stderr, "netvis: %s/%d too large, skipping sweep\n",
                        nv_ipstr(sub->net, net_buf), sub->prefix_len);
            } else {
                probe_subnet_tcp(sub->net, sub->prefix_len, sub->self_ip, set);
            }
        }

        read_arp_entries(sub->iface, sub->net, mask, set);

        for (int k = 0; k < set->count && host_count < max_hosts; k++) {
            struct nv_host *host = &out[host_count++];
            host->sub_index = sub_idx;
            host->ip = set->entries[k].ip;
            host->is_self = (sub->self_ip != 0U && set->entries[k].ip == sub->self_ip);
            snprintf(host->mac, sizeof host->mac, "%.17s", set->entries[k].mac);
            snprintf(host->name, sizeof host->name, "-");
            snprintf(host->vendor, sizeof host->vendor, "-");
            snprintf(host->svc, sizeof host->svc, "-");
        }
    }

    free(set);

    if (!opts->no_dns && host_count > 0)
        resolve_hosts_dns(out, host_count, !opts->no_probe);

    return host_count;
}

void nv_print_hosts(const struct nv_subnet *subs, int sub_count,
                    const struct nv_host *hosts, int host_count, bool enriched) {
    char net_buf[NV_IP_STR_MAX] = {};
    char ip_buf[NV_IP_STR_MAX] = {};

    for (int sub_idx = 0; sub_idx < sub_count; sub_idx++) {
        const struct nv_subnet *sub = &subs[sub_idx];
        const char *kind_str = nv_kind_str(sub->kind);
        bool has_hosts = false;

        for (int h = 0; h < host_count; h++) {
            if (hosts[h].sub_index != sub_idx)
                continue;
            has_hosts = true;

            const struct nv_host *host = &hosts[h];
            printf("%s\t%s\t%s/%d\t%s\t%s\t%s\t%s",
                   sub->iface, kind_str,
                   nv_ipstr(sub->net, net_buf), sub->prefix_len,
                   nv_ipstr(host->ip, ip_buf),
                   host->mac, host->name,
                   host->is_self ? "self" : "-");
            if (enriched) {
                printf("\t%s\t%s",
                       host->vendor[0] != '\0' ? host->vendor : "-",
                       host->svc[0] != '\0' ? host->svc : "-");
            }
            putchar('\n');
        }

        if (!has_hosts) {
            printf("%s\t%s\t%s/%d\t-\t-\t-\t-",
                   sub->iface, kind_str,
                   nv_ipstr(sub->net, net_buf), sub->prefix_len);
            if (enriched)
                printf("\t-\t-");
            putchar('\n');
        }
    }
}
