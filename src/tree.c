#include "netvis.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr int MAX_HOSTS_PER_SUBNET = 1'024;

struct tree_glyphs {
    const char *branch;
    const char *last;
    const char *pipe;
    const char *space;
};

static bool subnet_contains(const struct nv_subnet *subnets, int outer_idx, int inner_idx) {
    const struct nv_subnet *outer = &subnets[outer_idx];
    const struct nv_subnet *inner = &subnets[inner_idx];
    if (outer->kind != inner->kind || outer->prefix_len >= inner->prefix_len)
        return false;
    return (inner->net & nv_prefix_mask(outer->prefix_len)) == outer->net;
}

static int compare_hosts(const void *lhs, const void *rhs) {
    const struct nv_host *a = lhs;
    const struct nv_host *b = rhs;
    if (a->sub_index != b->sub_index)
        return a->sub_index < b->sub_index ? -1 : 1;
    if (a->ip != b->ip)
        return a->ip < b->ip ? -1 : 1;
    return 0;
}

static void walk_subnets(const struct nv_subnet *subnets, int sub_count,
                         const struct nv_host *hosts, int host_count,
                         int parent_idx, enum nv_net_kind kind, const char *prefix,
                         const struct tree_glyphs *glyphs) {
    int child_indices[NV_MAX_SUBS] = {};
    int child_count = 0;

    for (int i = 0; i < sub_count; i++) {
        if (subnets[i].kind != kind)
            continue;
        if (parent_idx >= 0 && !subnet_contains(subnets, parent_idx, i))
            continue;

        bool is_direct_child = true;
        for (int mid = 0; mid < sub_count && is_direct_child; mid++) {
            if (mid == i)
                continue;
            bool inside_parent = (parent_idx < 0) || subnet_contains(subnets, parent_idx, mid);
            if (inside_parent && subnet_contains(subnets, mid, i))
                is_direct_child = false;
        }

        if (is_direct_child && child_count < NV_MAX_SUBS)
            child_indices[child_count++] = i;
    }

    for (int k = 0; k < child_count; k++) {
        int sub_idx = child_indices[k];
        const struct nv_subnet *sub = &subnets[sub_idx];
        bool is_last = (k == child_count - 1);

        int host_indices[MAX_HOSTS_PER_SUBNET] = {};
        int sub_host_count = 0;
        for (int h = 0; h < host_count && sub_host_count < MAX_HOSTS_PER_SUBNET; h++) {
            if (hosts[h].sub_index == sub_idx)
                host_indices[sub_host_count++] = h;
        }

        bool has_nested_subnets = false;
        for (int j = 0; j < sub_count; j++) {
            if (subnet_contains(subnets, sub_idx, j)) {
                has_nested_subnets = true;
                break;
            }
        }

        char addr_buf[NV_IP_STR_MAX] = {};
        bool is_unreachable = (kind == NV_KIND_NONE);
        uint64_t total_addrs = 1ULL << (unsigned)(32 - sub->prefix_len);

        printf("%s%s%s/%d  [%s]  %llu addrs",
               prefix, is_last ? glyphs->last : glyphs->branch,
               nv_ipstr(sub->net, addr_buf), sub->prefix_len,
               sub->iface, (unsigned long long)total_addrs);
        if (is_unreachable)
            printf("  NOT CONNECTED (no route)");
        else if (sub_host_count > 0)
            printf("  %d up", sub_host_count);
        else if (!has_nested_subnets)
            printf("  no hosts seen");
        putchar('\n');

        char child_prefix[512] = {};
        snprintf(child_prefix, sizeof child_prefix, "%s%s",
                 prefix, is_last ? glyphs->space : glyphs->pipe);

        for (int h = 0; h < sub_host_count; h++) {
            const struct nv_host *host = &hosts[host_indices[h]];
            bool host_is_last = (h == sub_host_count - 1) && !has_nested_subnets;

            printf("%s%s%s  %s  %s",
                   child_prefix, host_is_last ? glyphs->last : glyphs->branch,
                   nv_ipstr(host->ip, addr_buf), host->mac, host->name);
            if (host->vendor[0] != '\0' && strcmp(host->vendor, "-") != 0)
                printf("  [%s]", host->vendor);
            if (host->svc[0] != '\0' && strcmp(host->svc, "-") != 0)
                printf("  {%s}", host->svc);
            if (host->is_self)
                printf("  (this host)");
            putchar('\n');
        }

        if (has_nested_subnets) {
            walk_subnets(subnets, sub_count, hosts, host_count,
                         sub_idx, kind, child_prefix, glyphs);
        }
    }
}

void nv_tree(const struct nv_subnet *subs, int sub_count,
             struct nv_host *hosts, int host_count, const struct nv_opts *opts) {
    static const struct tree_glyphs UNICODE_GLYPHS = {
        .branch = "├── ",
        .last   = "└── ",
        .pipe   = "│   ",
        .space  = "    ",
    };
    static const struct tree_glyphs ASCII_GLYPHS = {
        .branch = "|-- ",
        .last   = "`-- ",
        .pipe   = "|   ",
        .space  = "    ",
    };
    const struct tree_glyphs *glyphs = opts->ascii ? &ASCII_GLYPHS : &UNICODE_GLYPHS;

    if (host_count > 1)
        qsort(hosts, (size_t)host_count, sizeof *hosts, compare_hosts);

    puts("network");

    static constexpr enum nv_net_kind KINDS[3] = {
        NV_KIND_LAN, NV_KIND_VPN, NV_KIND_NONE,
    };
    static const char *const LABELS[3] = { "LAN", "VPN", "UNREACHABLE" };

    bool present[3] = {};
    int group_count = 0;
    for (size_t g = 0; g < NV_COUNTOF(KINDS); g++) {
        for (int i = 0; i < sub_count; i++) {
            if (subs[i].kind == KINDS[g]) {
                present[g] = true;
                group_count++;
                break;
            }
        }
    }

    int shown = 0;
    for (size_t g = 0; g < NV_COUNTOF(KINDS); g++) {
        if (!present[g])
            continue;
        bool is_last = (++shown == group_count);
        printf("%s%s\n", is_last ? glyphs->last : glyphs->branch, LABELS[g]);
        walk_subnets(subs, sub_count, hosts, host_count,
                     -1, KINDS[g], is_last ? glyphs->space : glyphs->pipe, glyphs);
    }
}

int nv_tree_stdin(const struct nv_opts *opts) {
    /* Coupled directly to the sscanf field widths below. */
    static_assert(NV_IFACE_MAX == 32U);
    static_assert(NV_KIND_MAX == 8U);
    static_assert(NV_IP_STR_MAX == 16U);
    static_assert(NV_MAC_MAX == 24U);
    static_assert(NV_NAME_MAX == 256U);
    static_assert(NV_VENDOR_MAX == 128U);
    static_assert(NV_SVC_MAX == 512U);

    struct nv_subnet *subs = calloc((size_t)NV_MAX_SUBS, sizeof *subs);
    struct nv_host *hosts = calloc((size_t)NV_MAX_HOSTS, sizeof *hosts);
    if (subs == nullptr || hosts == nullptr) {
        perror("netvis: calloc");
        free(subs);
        free(hosts);
        return 1;
    }

    int sub_count = 0;
    int host_count = 0;
    char line[2048] = {};

    while (fgets(line, sizeof line, stdin) != nullptr) {
        nv_trim_eol(line, sizeof line);

        char iface[NV_IFACE_MAX] = {};
        char kind_text[NV_KIND_MAX] = {};
        char cidr[40] = {};
        char ip_text[NV_IP_STR_MAX] = {};
        char mac[NV_MAC_MAX] = {};
        char name[NV_NAME_MAX] = {};
        char self_flag[8] = {};
        char vendor[NV_VENDOR_MAX] = "-";
        char svc[NV_SVC_MAX] = "-";

        int fields = sscanf(line,
            "%31[^\t]\t%7[^\t]\t%39[^\t]\t%15[^\t]\t%23[^\t]\t%255[^\t]\t%7[^\t]\t%127[^\t]\t%511[^\t]",
            iface, kind_text, cidr, ip_text, mac, name, self_flag, vendor, svc);
        if (fields < 7)
            continue;

        enum nv_net_kind kind = NV_KIND_NONE;
        if (!nv_kind_from_str(kind_text, &kind))
            continue;

        uint32_t net_val = 0U;
        int prefix_len = 0;
        if (!nv_parse_cidr(cidr, &net_val, &prefix_len))
            continue;

        int sub_idx = -1;
        for (int i = 0; i < sub_count; i++) {
            if (subs[i].net == net_val &&
                subs[i].prefix_len == prefix_len &&
                subs[i].kind == kind) {
                sub_idx = i;
                break;
            }
        }
        if (sub_idx < 0 && sub_count < NV_MAX_SUBS) {
            sub_idx = sub_count++;
            subs[sub_idx].kind = kind;
            snprintf(subs[sub_idx].iface, sizeof subs[sub_idx].iface, "%.31s", iface);
            subs[sub_idx].net = net_val;
            subs[sub_idx].prefix_len = prefix_len;
        }

        if (sub_idx < 0 || host_count >= NV_MAX_HOSTS)
            continue;
        if (strcmp(ip_text, "-") == 0)
            continue;

        struct in_addr host_addr = {};
        if (inet_pton(AF_INET, ip_text, &host_addr) != 1)
            continue;

        struct nv_host *host = &hosts[host_count++];
        host->sub_index = sub_idx;
        host->ip = ntohl(host_addr.s_addr);
        host->is_self = (strcmp(self_flag, "self") == 0);
        snprintf(host->mac, sizeof host->mac, "%.23s", mac);
        snprintf(host->name, sizeof host->name, "%.255s", name);
        snprintf(host->vendor, sizeof host->vendor, "%.127s", vendor);
        snprintf(host->svc, sizeof host->svc, "%.511s", svc);
    }

    nv_tree(subs, sub_count, hosts, host_count, opts);
    free(hosts);
    free(subs);
    return 0;
}
