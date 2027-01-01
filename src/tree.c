#include "netvis.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct tree_glyphs {
    const char *branch;
    const char *last;
    const char *pipe;
    const char *space;
};

static bool subnet_contains(const struct nv_subnet *subnets, int outer_idx, int inner_idx) {
    const struct nv_subnet *outer = &subnets[outer_idx];
    const struct nv_subnet *inner = &subnets[inner_idx];
    if (outer->kind != inner->kind ||
        outer->prefix_len >= inner->prefix_len ||
        strcmp(outer->iface, inner->iface) != 0) {
        return false;
    }
    return (inner->net & nv_prefix_mask(outer->prefix_len)) == outer->net;
}

static void find_subnet_host_range(const struct nv_host *hosts, int host_count,
                                   int sub_idx, int *start_out, int *end_out) {
    int lo = 0;
    int hi = host_count;
    while (lo < hi) {
        int mid = lo + ((hi - lo) / 2);
        if (hosts[mid].sub_index < sub_idx)
            lo = mid + 1;
        else
            hi = mid;
    }
    int start = lo;
    hi = host_count;
    while (lo < hi) {
        int mid = lo + ((hi - lo) / 2);
        if (hosts[mid].sub_index <= sub_idx)
            lo = mid + 1;
        else
            hi = mid;
    }
    *start_out = start;
    *end_out = lo;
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

static int display_width(const char *s, size_t len) {
    int cols = 0;
    for (size_t i = 0; i < len; i++) {
        if (((unsigned char)s[i] & 0xc0U) != 0x80U)
            cols++;
    }
    return cols;
}

static int next_tab_col(int col) {
    return ((col / 8) + 1) * 8;
}

static size_t utf8_fit_bytes(const char *s, size_t len, int max_cols) {
    if (len == 0U)
        return 0U;
    int cols = 0;
    size_t i = 0;
    while (i < len) {
        size_t next = i + 1U;
        while (next < len && ((unsigned char)s[next] & 0xc0U) == 0x80U)
            next++;
        if (cols > 0 && cols + 1 > max_cols)
            break;
        cols++;
        i = next;
        if (cols >= max_cols)
            break;
    }
    return i;
}

static void emit_continuation(const char *cont_prefix, int cont_cols,
                              int align_col, int *cur_col) {
    putchar('\n');
    fputs(cont_prefix, stdout);
    int pad = align_col - cont_cols;
    for (int i = 0; i < pad; i++)
        putchar(' ');
    *cur_col = align_col;
}

static void print_wrapped_field(const char *field, const char *cont_prefix,
                                int cont_cols, int align_col,
                                int term_width, int *cur_col) {
    size_t total_len = strlen(field);
    int total_cols = display_width(field, total_len);
    if (term_width <= 0 || *cur_col + total_cols <= term_width) {
        fputs(field, stdout);
        *cur_col += total_cols;
        return;
    }

    const char *p = field;
    while (*p != '\0') {
        size_t rem = strlen(p);
        int avail = term_width - *cur_col;
        if (avail <= 0) {
            emit_continuation(cont_prefix, cont_cols, align_col, cur_col);
            avail = term_width - *cur_col;
        }

        int rem_cols = display_width(p, rem);
        if (rem_cols <= avail) {
            fputs(p, stdout);
            *cur_col += rem_cols;
            break;
        }

        size_t fit = utf8_fit_bytes(p, rem, avail);
        size_t split = fit;
        for (size_t j = fit; j > 0U; j--) {
            if (p[j - 1U] == ',') {
                split = j;
                break;
            }
        }
        if (split == fit) {
            for (size_t j = fit; j > 0U; j--) {
                if (p[j - 1U] == ' ') {
                    split = j;
                    break;
                }
            }
        }
        if (split == 0U)
            split = fit;

        fwrite(p, 1U, split, stdout);
        p += split;
        if (*p != '\0')
            emit_continuation(cont_prefix, cont_cols, align_col, cur_col);
        else
            *cur_col += display_width(p - split, split);
    }
}

static void print_tree_fields(const char *lead_prefix, const char *cont_prefix,
                              const char *const *fields, const int *col_widths,
                              int field_count, int term_width) {
    fputs(lead_prefix, stdout);
    int cur_col = display_width(lead_prefix, strlen(lead_prefix));
    int cont_cols = display_width(cont_prefix, strlen(cont_prefix));
    int align_col = cont_cols;

    for (int i = 0; i < field_count; i++) {
        if (i > 0) {
            int tab_col = next_tab_col(cur_col);
            int fw = display_width(fields[i], strlen(fields[i]));
            if (term_width > 0 && tab_col + fw > term_width && cur_col > align_col) {
                emit_continuation(cont_prefix, cont_cols, align_col, &cur_col);
            } else {
                putchar('\t');
                cur_col = tab_col;
            }
        }
        if (i == 2 && (term_width <= 0 || cur_col + 4 < term_width))
            align_col = cur_col;

        int start_col = cur_col;
        print_wrapped_field(fields[i], cont_prefix, cont_cols, align_col, term_width, &cur_col);
        if (i < field_count - 1 && col_widths != nullptr && col_widths[i] > 0) {
            int used = cur_col - start_col;
            int pad = col_widths[i] - used;
            if (pad > 0 && (term_width <= 0 || cur_col + pad < term_width)) {
                for (int p = 0; p < pad; p++)
                    putchar(' ');
                cur_col += pad;
            }
        }
    }
    putchar('\n');
}

static void walk_subnets(const struct nv_subnet *subnets, int sub_count,
                         const struct nv_host *hosts, int host_count,
                         int parent_idx, enum nv_net_kind kind, const char *prefix,
                         const struct tree_glyphs *glyphs, int term_width) {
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

        int host_start = 0;
        int host_end = 0;
        find_subnet_host_range(hosts, host_count, sub_idx, &host_start, &host_end);
        int sub_host_count = host_end - host_start;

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

        char child_prefix[512] = {};
        snprintf(child_prefix, sizeof child_prefix, "%s%s",
                 prefix, is_last ? glyphs->space : glyphs->pipe);

        char lead_prefix[544] = {};
        snprintf(lead_prefix, sizeof lead_prefix, "%s%s",
                 prefix, is_last ? glyphs->last : glyphs->branch);

        char cidr_field[32] = {};
        char iface_field[NV_IFACE_MAX + 4] = {};
        char addrs_field[32] = {};
        char status_field[32] = {};

        snprintf(cidr_field, sizeof cidr_field, "%s/%d",
                 nv_ipstr(sub->net, addr_buf), sub->prefix_len);
        snprintf(iface_field, sizeof iface_field, "[%s]", sub->iface);
        snprintf(addrs_field, sizeof addrs_field, "%llu addrs",
                 (unsigned long long)total_addrs);

        const char *sub_fields[4] = { cidr_field, iface_field, addrs_field, nullptr };
        int sub_field_count = 3;
        if (is_unreachable) {
            snprintf(status_field, sizeof status_field, "NOT CONNECTED (no route)");
            sub_fields[sub_field_count++] = status_field;
        } else if (sub_host_count > 0) {
            snprintf(status_field, sizeof status_field, "%d up", sub_host_count);
            sub_fields[sub_field_count++] = status_field;
        } else if (!has_nested_subnets) {
            snprintf(status_field, sizeof status_field, "no hosts seen");
            sub_fields[sub_field_count++] = status_field;
        }

        print_tree_fields(lead_prefix, child_prefix, sub_fields, nullptr, sub_field_count, term_width);

        int host_col_max[6] = {};
        if (sub_host_count > 1) {
            for (int h = host_start; h < host_end; h++) {
                const struct nv_host *host = &hosts[h];
                char ip_tmp[NV_IP_STR_MAX] = {};
                const char *ip_s = nv_ipstr(host->ip, ip_tmp);
                int w0 = display_width(ip_s, strlen(ip_s));
                int w1 = display_width(host->mac, strlen(host->mac));
                int w2 = display_width(host->name, strlen(host->name));
                if (w0 > host_col_max[0]) host_col_max[0] = w0;
                if (w1 > host_col_max[1]) host_col_max[1] = w1;
                if (w2 > host_col_max[2]) host_col_max[2] = w2;
                if (host->vendor[0] != '\0' && strcmp(host->vendor, "-") != 0) {
                    int w3 = display_width(host->vendor, strlen(host->vendor)) + 2;
                    if (w3 > host_col_max[3]) host_col_max[3] = w3;
                }
            }
            if (term_width > 0) {
                int cap = term_width / 3;
                for (int c = 0; c < 4; c++) {
                    if (host_col_max[c] > cap)
                        host_col_max[c] = cap;
                }
            }
        }

        for (int h = host_start; h < host_end; h++) {
            const struct nv_host *host = &hosts[h];
            bool host_is_last = (h == host_end - 1) && !has_nested_subnets;

            char host_lead[544] = {};
            snprintf(host_lead, sizeof host_lead, "%s%s",
                     child_prefix, host_is_last ? glyphs->last : glyphs->branch);

            char host_cont[544] = {};
            snprintf(host_cont, sizeof host_cont, "%s%s",
                     child_prefix,
                     host_is_last ? glyphs->space : glyphs->pipe);

            char ip_field[NV_IP_STR_MAX] = {};
            char vendor_field[NV_VENDOR_MAX + 4] = {};
            char svc_field[NV_SVC_MAX + 4] = {};

            const char *host_fields[6] = {
                nv_ipstr(host->ip, ip_field), host->mac, host->name,
            };
            int host_field_count = 3;
            if (host->vendor[0] != '\0' && strcmp(host->vendor, "-") != 0) {
                snprintf(vendor_field, sizeof vendor_field, "[%s]", host->vendor);
                host_fields[host_field_count++] = vendor_field;
            }
            if (host->svc[0] != '\0' && strcmp(host->svc, "-") != 0) {
                snprintf(svc_field, sizeof svc_field, "{%s}", host->svc);
                host_fields[host_field_count++] = svc_field;
            }
            if (host->is_self)
                host_fields[host_field_count++] = "(this host)";

            print_tree_fields(host_lead, host_cont, host_fields,
                              sub_host_count > 1 ? host_col_max : nullptr,
                              host_field_count, term_width);
        }

        if (has_nested_subnets) {
            walk_subnets(subnets, sub_count, hosts, host_count,
                         sub_idx, kind, child_prefix, glyphs, term_width);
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
    int term_width = nv_term_width();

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
                     -1, KINDS[g], is_last ? glyphs->space : glyphs->pipe, glyphs, term_width);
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
                subs[i].kind == kind &&
                strcmp(subs[i].iface, iface) == 0) {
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
