#include "netvis.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdbit.h>
#include <stdio.h>
#include <string.h>

static constexpr int MAX_INTERFACES   = 64;
static constexpr int MAX_ROUTES       = 512;
static constexpr unsigned RTF_UP_FLAG = 0x1U;

struct iface_entry {
    char name[NV_IFACE_MAX];
    uint32_t addr;
    uint32_t mask;
    unsigned flags;
};

struct route_entry {
    char iface[NV_IFACE_MAX];
    uint32_t dest;
    uint32_t mask;
    int prefix_len;
};

static bool is_vpn_prefix(const char *name) {
    static const char *const VPN_PREFIXES[] = {
        "tun", "tap", "wg", "tailscale", "ppp", "zt",
        "ipsec", "vti", "nordlynx", "proton", "mullvad", "utun",
    };
    for (size_t i = 0; i < NV_COUNTOF(VPN_PREFIXES); i++) {
        if (strncmp(name, VPN_PREFIXES[i], strlen(VPN_PREFIXES[i])) == 0)
            return true;
    }
    return false;
}

static enum nv_net_kind classify_iface(const struct iface_entry *ifaces, int iface_count,
                                       const char *name) {
    for (int i = 0; i < iface_count; i++) {
        if (strcmp(ifaces[i].name, name) == 0 && (ifaces[i].flags & IFF_POINTOPOINT) != 0U)
            return NV_KIND_VPN;
    }
    return is_vpn_prefix(name) ? NV_KIND_VPN : NV_KIND_LAN;
}

static uint32_t find_local_addr(const struct iface_entry *ifaces, int iface_count,
                                const char *name) {
    for (int i = 0; i < iface_count; i++) {
        if (strcmp(ifaces[i].name, name) == 0)
            return ifaces[i].addr;
    }
    return 0U;
}

static bool add_subnet(struct nv_subnet *out, int *count, int max_subs,
                       const char *iface, enum nv_net_kind kind,
                       uint32_t net, int prefix_len, uint32_t self_ip) {
    for (int i = 0; i < *count; i++) {
        if (out[i].net == net &&
            out[i].prefix_len == prefix_len &&
            out[i].kind == kind &&
            strcmp(out[i].iface, iface) == 0) {
            return false;
        }
    }
    if (*count >= max_subs)
        return false;

    struct nv_subnet *sub = &out[(*count)++];
    snprintf(sub->iface, sizeof sub->iface, "%.31s", iface);
    sub->kind = kind;
    sub->net = net;
    sub->prefix_len = prefix_len;
    sub->self_ip = self_ip;
    return true;
}

static int load_interfaces(struct iface_entry *out, int max_ifaces) {
    struct ifaddrs *list = nullptr;
    if (getifaddrs(&list) != 0) {
        perror("netvis: getifaddrs");
        return -1;
    }

    int count = 0;
    for (struct ifaddrs *cur = list; cur != nullptr && count < max_ifaces; cur = cur->ifa_next) {
        if (cur->ifa_addr == nullptr || cur->ifa_netmask == nullptr)
            continue;
        if (cur->ifa_addr->sa_family != AF_INET)
            continue;
        if ((cur->ifa_flags & IFF_LOOPBACK) != 0U || (cur->ifa_flags & IFF_UP) == 0U)
            continue;

        struct iface_entry *entry = &out[count++];
        snprintf(entry->name, sizeof entry->name, "%.31s", cur->ifa_name);
        entry->addr = ntohl(((const struct sockaddr_in *)cur->ifa_addr)->sin_addr.s_addr);
        entry->mask = ntohl(((const struct sockaddr_in *)cur->ifa_netmask)->sin_addr.s_addr);
        entry->flags = cur->ifa_flags;
    }

    freeifaddrs(list);
    return count;
}

static int load_routes(struct route_entry *out, int max_routes) {
    static_assert(NV_IFACE_MAX == 32U);
    FILE *file = fopen("/proc/net/route", "r");
    if (file == nullptr)
        return 0;

    int count = 0;
    char line[256] = {};
    if (fgets(line, sizeof line, file) != nullptr) {
        while (fgets(line, sizeof line, file) != nullptr && count < max_routes) {
            char iface[NV_IFACE_MAX] = {};
            char dest_hex[16] = {};
            char gw_hex[16] = {};
            char flags_hex[16] = {};
            char refcnt_str[16] = {};
            char use_str[16] = {};
            char metric_str[16] = {};
            char mask_hex[16] = {};

            int fields = sscanf(line, "%31s %15s %15s %15s %15s %15s %15s %15s",
                                iface, dest_hex, gw_hex, flags_hex,
                                refcnt_str, use_str, metric_str, mask_hex);
            if (fields != 8)
                continue;

            uint32_t dest = 0U;
            uint32_t flags = 0U;
            uint32_t mask = 0U;
            if (!nv_parse_u32_base(dest_hex, 16, &dest) ||
                !nv_parse_u32_base(flags_hex, 16, &flags) ||
                !nv_parse_u32_base(mask_hex, 16, &mask)) {
                continue;
            }
            if ((flags & RTF_UP_FLAG) == 0U)
                continue;

            struct route_entry *route = &out[count++];
            snprintf(route->iface, sizeof route->iface, "%.31s", iface);
            route->dest = ntohl(dest);
            route->mask = ntohl(mask);
            route->prefix_len = (int)stdc_count_ones(route->mask);
        }
    }

    fclose(file);
    return count;
}

int nv_ifaces(int cidr_count, char **cidrs, struct nv_subnet *out, int max_subs) {
    struct iface_entry ifaces[MAX_INTERFACES] = {};
    int iface_count = load_interfaces(ifaces, MAX_INTERFACES);
    if (iface_count < 0)
        return -1;

    struct route_entry routes[MAX_ROUTES] = {};
    int route_count = load_routes(routes, MAX_ROUTES);

    int sub_count = 0;

    if (cidr_count > 0) {
        for (int idx = 0; idx < cidr_count; idx++) {
            uint32_t net = 0U;
            int prefix_len = 0;
            if (!nv_parse_cidr(cidrs[idx], &net, &prefix_len)) {
                fprintf(stderr, "netvis: bad CIDR '%s'\n", cidrs[idx]);
                return -2;
            }

            /* Longest-prefix match against active routes. */
            int best = -1;
            for (int r = 0; r < route_count; r++) {
                bool matches = (net & routes[r].mask) == routes[r].dest;
                if (matches && (best < 0 || routes[r].prefix_len > routes[best].prefix_len))
                    best = r;
            }

            if (best < 0) {
                add_subnet(out, &sub_count, max_subs, "-", NV_KIND_NONE, net, prefix_len, 0U);
            } else {
                const char *iface = routes[best].iface;
                enum nv_net_kind kind = classify_iface(ifaces, iface_count, iface);
                uint32_t self_ip = find_local_addr(ifaces, iface_count, iface);
                add_subnet(out, &sub_count, max_subs, iface, kind, net, prefix_len, self_ip);
            }
        }
        return sub_count;
    }

    for (int i = 0; i < iface_count; i++) {
        const struct iface_entry *entry = &ifaces[i];
        enum nv_net_kind kind = classify_iface(ifaces, iface_count, entry->name);
        uint32_t net = entry->addr & entry->mask;
        int prefix_len = (int)stdc_count_ones(entry->mask);
        add_subnet(out, &sub_count, max_subs, entry->name, kind, net, prefix_len, entry->addr);
    }

    /* Include non-default routes exiting through VPN interfaces. */
    for (int r = 0; r < route_count; r++) {
        const struct route_entry *route = &routes[r];
        if (route->prefix_len == 0)
            continue;
        if (classify_iface(ifaces, iface_count, route->iface) != NV_KIND_VPN)
            continue;
        uint32_t self_ip = find_local_addr(ifaces, iface_count, route->iface);
        add_subnet(out, &sub_count, max_subs, route->iface, NV_KIND_VPN,
                   route->dest, route->prefix_len, self_ip);
    }

    return sub_count;
}

void nv_print_ifaces(const struct nv_subnet *subs, int sub_count) {
    char net_buf[NV_IP_STR_MAX] = {};
    char self_buf[NV_IP_STR_MAX] = {};
    for (int i = 0; i < sub_count; i++) {
        printf("%s\t%s\t%s/%d\t%s\n",
               subs[i].iface,
               nv_kind_str(subs[i].kind),
               nv_ipstr(subs[i].net, net_buf),
               subs[i].prefix_len,
               nv_ipstr(subs[i].self_ip, self_buf));
    }
}
