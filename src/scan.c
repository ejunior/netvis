#include "netvis.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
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

static void probe_subnet_tcp(uint32_t net, uint32_t mask, uint32_t self_ip,
                             struct host_set *set) {
    static constexpr uint16_t LIVENESS_PORTS[] = { 80, 443, 22 };
    struct pollfd fds[PROBE_BATCH_SIZE] = {};
    uint32_t ips[PROBE_BATCH_SIZE] = {};
    int batch_count = 0;

    uint32_t first = (mask == 0xffff'ffffU) ? net : net + 1U;
    uint32_t last  = (mask == 0xffff'ffffU) ? net : (net | ~mask) - 1U;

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

static void resolve_reverse_dns(uint32_t ip, char out[static NV_NAME_MAX]) {
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(ip),
    };
    char resolved[NI_MAXHOST] = {};
    int rc = getnameinfo((const struct sockaddr *)&addr, sizeof addr,
                         resolved, sizeof resolved, nullptr, 0, NI_NAMEREQD);
    if (rc == 0)
        snprintf(out, NV_NAME_MAX, "%.255s", resolved);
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
                probe_subnet_tcp(sub->net, mask, sub->self_ip, set);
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

            if (!opts->no_dns)
                resolve_reverse_dns(host->ip, host->name);
        }
    }

    free(set);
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
