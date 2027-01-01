#ifndef NETVIS_H
#define NETVIS_H

#include <stddef.h>
#include <stdint.h>

#ifndef NETVIS_VERSION
#define NETVIS_VERSION "1.2.2"
#endif

/* Compile-time array length; rejects pointers via C23 typeof + _Generic. */
#define NV_COUNTOF(arr) \
    _Generic(&(arr), \
        typeof((arr)[0]) (*)[sizeof(arr) / sizeof((arr)[0])]: sizeof(arr) / sizeof((arr)[0]))

/* Shared buffer sizes and collection limits. */
enum : size_t {
    NV_IFACE_MAX  = 32,
    NV_KIND_MAX   = 8,
    NV_IP_STR_MAX = 16,
    NV_MAC_MAX    = 24,
    NV_NAME_MAX   = 256,
    NV_VENDOR_MAX = 128,
    NV_SVC_MAX    = 512,
};

/* Guard buffer capacities coupled to fixed sscanf/snprintf field widths. */
static_assert(NV_IFACE_MAX == 32U);
static_assert(NV_KIND_MAX == 8U);
static_assert(NV_IP_STR_MAX == 16U);
static_assert(NV_MAC_MAX == 24U);
static_assert(NV_NAME_MAX == 256U);
static_assert(NV_VENDOR_MAX == 128U);
static_assert(NV_SVC_MAX == 512U);

enum : int {
    NV_MAX_SUBS          = 1'024,
    NV_MAX_HOSTS         = 65'536,
    NV_DEFAULT_MAX_HOSTS = 1'024,
};

/* Execution mode selected via CLI flags (-i, -s, -e, -t, or default full). */
enum nv_mode : int {
    NV_MODE_FULL = 0,
    NV_MODE_IFACES,
    NV_MODE_SCAN,
    NV_MODE_ENRICH,
    NV_MODE_TREE,
};

/* Network classification for a subnet (1-byte C23 typed enum). */
enum nv_net_kind : uint8_t {
    NV_KIND_LAN = 0,
    NV_KIND_VPN,
    NV_KIND_NONE,
};

/* Parsed command-line options shared across pipeline stages. */
struct nv_opts {
    enum nv_mode mode;
    bool no_probe;   /* -n: passive mode (no network traffic; ARP, /etc/hosts, OUI only) */
    bool no_dns;     /* -r: skip reverse DNS lookups */
    long max_hosts;  /* -m: skip probing subnets larger than this value */
    bool no_avahi;   /* -A: skip Avahi/mDNS lookups */
    bool no_vendor;  /* -V: skip IEEE OUI MAC vendor lookups */
    bool no_ports;   /* -P: skip common TCP port and banner probes */
    bool ascii;      /* -a: use ASCII characters instead of Unicode */
    bool screen;     /* --screen: force TTY tree output even when piped */
};

/* Discovered or user-supplied IPv4 subnet entry (host byte order). */
struct nv_subnet {
    char iface[NV_IFACE_MAX];
    uint32_t net;
    uint32_t self_ip;       /* local IPv4 on this interface, or 0 */
    int prefix_len;
    enum nv_net_kind kind;
};

/* Discovered host belonging to a subnet index in nv_subnet[]. */
struct nv_host {
    int sub_index;
    uint32_t ip;
    char mac[NV_MAC_MAX];
    char name[NV_NAME_MAX];
    char vendor[NV_VENDOR_MAX];
    char svc[NV_SVC_MAX];
    bool is_self;
};

/* Convert CIDR prefix length (0..32) to a host-byte-order IPv4 netmask. */
[[nodiscard]] static inline uint32_t nv_prefix_mask(int prefix_len) {
    return prefix_len > 0 ? (0xffff'ffffU << (unsigned)(32 - prefix_len)) : 0U;
}

/* util.c: shared formatting, timing, limits, and strict parsing helpers. */
[[nodiscard]] const char *nv_ipstr(uint32_t host_ip, char buf[static NV_IP_STR_MAX]);
[[nodiscard]] const char *nv_kind_str(enum nv_net_kind kind);
[[nodiscard]] bool nv_kind_from_str(const char *text, enum nv_net_kind *out);
[[nodiscard]] long nv_now_ms(void);
void nv_raise_nofile_limit(unsigned long target);
void nv_trim_eol(char *buf, size_t cap);
[[nodiscard]] bool nv_parse_u32_base(const char *text, int base, uint32_t *out);
[[nodiscard]] bool nv_parse_int_range(const char *text, int min_val, int max_val, int *out);
[[nodiscard]] bool nv_parse_cidr(const char *text, uint32_t *net_out, int *prefix_out);
[[nodiscard]] int nv_term_width(void);
void nv_progress_start(void);
void nv_progress_stop(void);

/* ifaces.c: returns subnet count, -1 on system error, -2 on invalid CIDR. */
[[nodiscard]] int nv_ifaces(int cidr_count, char **cidrs,
                            struct nv_subnet *out, int max_subs);
void nv_print_ifaces(const struct nv_subnet *subs, int sub_count);

/* Result status for reverse DNS PTR response parsing. */
enum nv_dns_status : int {
    NV_DNS_OK = 0,
    NV_DNS_NXDOMAIN,
    NV_DNS_ERROR,
};

/* scan.c: discover hosts on each subnet and emit TSV records. */
void nv_subnet_host_range(uint32_t net, int prefix_len,
                          uint32_t *first_out, uint32_t *last_out);
[[nodiscard]] size_t nv_dns_build_ptr_query(uint32_t host_ip, uint16_t txid,
                                            uint8_t *out, size_t cap);
[[nodiscard]] enum nv_dns_status nv_dns_parse_ptr_response(
    const uint8_t *pkt, size_t len, uint16_t expected_txid,
    char *out, size_t cap);
void nv_load_etc_hosts(const char *path, struct nv_host *hosts, int host_count);
void nv_dns_resolve_server(const char *server_ip, uint16_t port,
                           struct nv_host *hosts, int host_count, int timeout_ms);
[[nodiscard]] int nv_scan(const struct nv_subnet *subs, int sub_count,
                          const struct nv_opts *opts,
                          struct nv_host *out, int max_hosts);
void nv_print_hosts(const struct nv_subnet *subs, int sub_count,
                    const struct nv_host *hosts, int host_count, bool enriched);

/* enrich.c: populate vendor, mDNS names/services, and TCP port banners. */
void nv_resolve_oui_file(const char *path, struct nv_host *hosts, int host_count);
void nv_enrich_avahi_timeout(struct nv_host *hosts, int host_count, int timeout_ms);
void nv_enrich(struct nv_host *hosts, int host_count, const struct nv_opts *opts);
void nv_sanitize_banner(const char *in, size_t in_len, char *out, size_t cap);
[[nodiscard]] bool nv_extract_http_banner(const char *buf, size_t len,
                                          char *out, size_t cap);
[[nodiscard]] bool nv_extract_tls_cn(const uint8_t *raw, size_t raw_len,
                                     char *out, size_t cap);
void nv_merge_services(char *dst, size_t cap, const char *src);

/* tree.c: render subnets and hosts as a nested hierarchy. */
void nv_tree(const struct nv_subnet *subs, int sub_count,
             struct nv_host *hosts, int host_count, const struct nv_opts *opts);
[[nodiscard]] int nv_tree_stdin(const struct nv_opts *opts);

#endif
