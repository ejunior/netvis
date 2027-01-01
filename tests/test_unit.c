#include "../src/netvis.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int tests_run = 0;
static int tests_failed = 0;

#define EXPECT_TRUE(cond) do { \
    tests_run++; \
    auto nv_cond_val = (cond); \
    if (!nv_cond_val) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        tests_failed++; \
    } \
} while (0)

#define EXPECT_STR_EQ(actual, expected) do { \
    tests_run++; \
    const char *nv_act_str = (actual); \
    const char *nv_exp_str = (expected); \
    if (strcmp(nv_act_str, nv_exp_str) != 0) { \
        fprintf(stderr, "FAIL %s:%d: got '%s', expected '%s'\n", \
                __FILE__, __LINE__, nv_act_str, nv_exp_str); \
        tests_failed++; \
    } \
} while (0)

#define EXPECT_U32_EQ(actual, expected) do { \
    tests_run++; \
    auto nv_act_u32 = (uint32_t)(actual); \
    auto nv_exp_u32 = (uint32_t)(expected); \
    if (nv_act_u32 != nv_exp_u32) { \
        fprintf(stderr, "FAIL %s:%d: got 0x%08x, expected 0x%08x\n", \
                __FILE__, __LINE__, (unsigned)nv_act_u32, (unsigned)nv_exp_u32); \
        tests_failed++; \
    } \
} while (0)

static void test_prefix_mask(void) {
    EXPECT_U32_EQ(nv_prefix_mask(0),  0x0000'0000U);
    EXPECT_U32_EQ(nv_prefix_mask(8),  0xff00'0000U);
    EXPECT_U32_EQ(nv_prefix_mask(16), 0xffff'0000U);
    EXPECT_U32_EQ(nv_prefix_mask(24), 0xffff'ff00U);
    EXPECT_U32_EQ(nv_prefix_mask(31), 0xffff'fffeU);
    EXPECT_U32_EQ(nv_prefix_mask(32), 0xffff'ffffU);
}

static void test_ipstr_and_kinds(void) {
    char buf[NV_IP_STR_MAX] = {};
    EXPECT_STR_EQ(nv_ipstr(0x0000'0000U, buf), "0.0.0.0");
    EXPECT_STR_EQ(nv_ipstr(0xc0a8'010aU, buf), "192.168.1.10");
    EXPECT_STR_EQ(nv_ipstr(0xffff'ffffU, buf), "255.255.255.255");

    EXPECT_STR_EQ(nv_kind_str(NV_KIND_LAN), "lan");
    EXPECT_STR_EQ(nv_kind_str(NV_KIND_VPN), "vpn");
    EXPECT_STR_EQ(nv_kind_str(NV_KIND_NONE), "none");

    enum nv_net_kind kind = NV_KIND_NONE;
    EXPECT_TRUE(nv_kind_from_str("lan", &kind) && kind == NV_KIND_LAN);
    EXPECT_TRUE(nv_kind_from_str("vpn", &kind) && kind == NV_KIND_VPN);
    EXPECT_TRUE(nv_kind_from_str("none", &kind) && kind == NV_KIND_NONE);
    EXPECT_TRUE(!nv_kind_from_str("invalid", &kind));
    EXPECT_TRUE(!nv_kind_from_str(nullptr, &kind));
}

static uint32_t bump_counter(int *counter) {
    (*counter)++;
    return 42U;
}

static void test_macro_single_eval_and_countof(void) {
    int calls = 0;
    EXPECT_U32_EQ(bump_counter(&calls), 42U);
    EXPECT_TRUE(calls == 1);

    int sample[7] = {};
    static_assert(NV_COUNTOF(sample) == 7U);
    EXPECT_TRUE(NV_COUNTOF(sample) == 7U);
}

static void test_parsers(void) {
    uint32_t uval = 0U;
    EXPECT_TRUE(nv_parse_u32_base("0x2", 16, &uval));
    EXPECT_U32_EQ(uval, 2U);
    EXPECT_TRUE(nv_parse_u32_base("ff", 16, &uval));
    EXPECT_U32_EQ(uval, 255U);
    EXPECT_TRUE(!nv_parse_u32_base("", 16, &uval));
    EXPECT_TRUE(!nv_parse_u32_base("-1", 16, &uval));
    EXPECT_TRUE(!nv_parse_u32_base("12zz", 16, &uval));

    int ival = 0;
    EXPECT_TRUE(nv_parse_int_range("0", 0, 32, &ival) && ival == 0);
    EXPECT_TRUE(nv_parse_int_range("24", 0, 32, &ival) && ival == 24);
    EXPECT_TRUE(nv_parse_int_range("32", 0, 32, &ival) && ival == 32);
    EXPECT_TRUE(!nv_parse_int_range("-1", 0, 32, &ival));
    EXPECT_TRUE(!nv_parse_int_range("33", 0, 32, &ival));
    EXPECT_TRUE(!nv_parse_int_range("24xyz", 0, 32, &ival));
    EXPECT_TRUE(!nv_parse_int_range("", 0, 32, &ival));

    uint32_t net = 0U;
    int plen = 0;
    EXPECT_TRUE(nv_parse_cidr("192.168.15.99/24", &net, &plen));
    EXPECT_U32_EQ(net, 0xc0a8'0f00U);
    EXPECT_TRUE(plen == 24);
    EXPECT_TRUE(!nv_parse_cidr("192.168.15.1", &net, &plen));
    EXPECT_TRUE(!nv_parse_cidr("192.168.15.1/33", &net, &plen));
    EXPECT_TRUE(!nv_parse_cidr("192.168.15.1/24bad", &net, &plen));
}

static void test_trim_eol(void) {
    char a[16] = "hello\r\n";
    nv_trim_eol(a, sizeof a);
    EXPECT_STR_EQ(a, "hello");

    char b[16] = "world\n";
    nv_trim_eol(b, sizeof b);
    EXPECT_STR_EQ(b, "world");

    char c[16] = "plain";
    nv_trim_eol(c, sizeof c);
    EXPECT_STR_EQ(c, "plain");
}

static void test_ifaces_validation(void) {
    struct nv_subnet subs[8] = {};
    char *bad1[] = { "notacidr" };
    char *bad2[] = { "10.0.0.1/33" };
    char *bad3[] = { "10.0.0.1/24extra" };
    char *good[] = { "192.0.2.55/24", "192.0.2.10/24" };

    EXPECT_TRUE(nv_ifaces(1, bad1, subs, 8) == -2);
    EXPECT_TRUE(nv_ifaces(1, bad2, subs, 8) == -2);
    EXPECT_TRUE(nv_ifaces(1, bad3, subs, 8) == -2);

    /* Both CIDRs mask to 192.0.2.0/24 and deduplicate to 1 entry. */
    int count = nv_ifaces(2, good, subs, 8);
    EXPECT_TRUE(count == 1);
    EXPECT_U32_EQ(subs[0].net, 0xc000'0200U);
    EXPECT_TRUE(subs[0].prefix_len == 24);
}

static void test_sanitize_banner(void) {
    char out[64] = {};
    const char *raw = "  Hello,\t(World){!}\r\n\x01  ";
    nv_sanitize_banner(raw, strlen(raw), out, sizeof out);
    EXPECT_STR_EQ(out, "Hello World !");

    nv_sanitize_banner("", 0U, out, sizeof out);
    EXPECT_STR_EQ(out, "");
}

static void test_http_banner(void) {
    char out[64] = {};

    const char *with_title =
        "HTTP/1.1 200 OK\r\nServer: nginx/1.30\r\n\r\n"
        "<html><head><TITLE> My   Router </TITLE></head></html>";
    EXPECT_TRUE(nv_extract_http_banner(with_title, strlen(with_title), out, sizeof out));
    EXPECT_STR_EQ(out, "My Router");

    const char *redirect =
        "HTTP/1.1 301 Moved Permanently\r\nServer: micro_httpd\r\n\r\n"
        "<html><title>301 Moved Permanently</title></html>";
    EXPECT_TRUE(nv_extract_http_banner(redirect, strlen(redirect), out, sizeof out));
    EXPECT_STR_EQ(out, "micro_httpd");

    const char *empty = "HTTP/1.0 204 No Content\r\n\r\n";
    EXPECT_TRUE(!nv_extract_http_banner(empty, strlen(empty), out, sizeof out));
}

static size_t append_cn_attr(uint8_t *dst, const char *cn) {
    size_t len = strlen(cn);
    static constexpr uint8_t OID_CN[5] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    memcpy(dst, OID_CN, sizeof OID_CN);
    dst[5] = 0x0cU; /* UTF8String */
    dst[6] = (uint8_t)len;
    memcpy(dst + 7U, cn, len);
    return 7U + len;
}

static void test_tls_cn(void) {
    uint8_t cert_body[128] = {};
    size_t body_len = 0U;
    body_len += append_cn_attr(cert_body + body_len, "Example Issuer CA");
    body_len += append_cn_attr(cert_body + body_len, "host.example.local");

    /* Build a TLS 1.2 Certificate handshake split across two TLS records. */
    uint8_t hs[160] = {};
    size_t hs_len = 0U;
    size_t msg_len = 6U + body_len;
    hs[hs_len++] = 0x0bU; /* Certificate */
    hs[hs_len++] = 0x00U;
    hs[hs_len++] = (uint8_t)((msg_len >> 8U) & 0xffU);
    hs[hs_len++] = (uint8_t)(msg_len & 0xffU);

    size_t list_len = 3U + body_len;
    hs[hs_len++] = 0x00U;
    hs[hs_len++] = (uint8_t)((list_len >> 8U) & 0xffU);
    hs[hs_len++] = (uint8_t)(list_len & 0xffU);

    hs[hs_len++] = 0x00U;
    hs[hs_len++] = (uint8_t)((body_len >> 8U) & 0xffU);
    hs[hs_len++] = (uint8_t)(body_len & 0xffU);

    memcpy(hs + hs_len, cert_body, body_len);
    hs_len += body_len;

    size_t split = hs_len / 2U;
    uint8_t raw[256] = {};
    size_t raw_len = 0U;

    raw[raw_len++] = 0x16U;
    raw[raw_len++] = 0x03U;
    raw[raw_len++] = 0x03U;
    raw[raw_len++] = 0x00U;
    raw[raw_len++] = (uint8_t)split;
    memcpy(raw + raw_len, hs, split);
    raw_len += split;

    size_t rest = hs_len - split;
    raw[raw_len++] = 0x16U;
    raw[raw_len++] = 0x03U;
    raw[raw_len++] = 0x03U;
    raw[raw_len++] = 0x00U;
    raw[raw_len++] = (uint8_t)rest;
    memcpy(raw + raw_len, hs + split, rest);
    raw_len += rest;

    char cn[64] = {};
    EXPECT_TRUE(nv_extract_tls_cn(raw, raw_len, cn, sizeof cn));
    EXPECT_STR_EQ(cn, "host.example.local");

    /* Truncated/invalid records must safely return false. */
    uint8_t bad[4] = { 0x16U, 0x03U, 0x03U, 0x00U };
    EXPECT_TRUE(!nv_extract_tls_cn(bad, sizeof bad, cn, sizeof cn));
    EXPECT_TRUE(!nv_extract_tls_cn(nullptr, 0U, cn, sizeof cn));
}

static void test_merge_services(void) {
    char dst[NV_SVC_MAX] = "ssh(OpenSSH_9.9),http";
    nv_merge_services(dst, sizeof dst, "ssh,https(example.local),http(nginx),dns");
    EXPECT_STR_EQ(dst, "ssh(OpenSSH_9.9),http,https(example.local),dns");
}

static void test_enrich_vendor_only(void) {
    struct nv_host hosts[2] = {
        { .sub_index = 0, .ip = 0xc0a8'0104U, .mac = "a6:ce:3e:9b:42:6d", .name = "-" },
        { .sub_index = 0, .ip = 0x0a08'0001U, .mac = "-",                 .name = "gw" },
    };
    struct nv_opts opts = { .no_avahi = true, .no_ports = true, .no_vendor = false };
    nv_enrich(hosts, 2, &opts);
    EXPECT_STR_EQ(hosts[0].vendor, "(random-mac)");
    EXPECT_STR_EQ(hosts[0].svc, "-");
    EXPECT_STR_EQ(hosts[1].vendor, "-");
    EXPECT_STR_EQ(hosts[1].svc, "-");
}

static void test_tree_render(void) {
    struct nv_subnet subs[4] = {
        { .iface = "eth0", .kind = NV_KIND_LAN,  .net = 0xc0a8'0100U, .prefix_len = 24 },
        { .iface = "wg0",  .kind = NV_KIND_VPN,  .net = 0x0a08'0000U, .prefix_len = 16 },
        { .iface = "wg0",  .kind = NV_KIND_VPN,  .net = 0x0a08'0000U, .prefix_len = 24 },
        { .iface = "-",    .kind = NV_KIND_NONE, .net = 0xac10'0000U, .prefix_len = 24 },
    };
    struct nv_host hosts[2] = {
        {
            .sub_index = 0, .ip = 0xc0a8'010aU, .mac = "00:11:22:33:44:55",
            .name = "box", .vendor = "Example Corp", .svc = "ssh", .is_self = true,
        },
        {
            .sub_index = 2, .ip = 0x0a08'0001U, .mac = "-",
            .name = "router.local", .vendor = "-", .svc = "dns", .is_self = false,
        },
    };
    struct nv_opts opts = { .ascii = true };

    int pipe_fds[2] = { -1, -1 };
    EXPECT_TRUE(pipe(pipe_fds) == 0);
    fflush(stdout);
    int saved_stdout = dup(STDOUT_FILENO);
    EXPECT_TRUE(saved_stdout >= 0);
    EXPECT_TRUE(dup2(pipe_fds[1], STDOUT_FILENO) >= 0);
    close(pipe_fds[1]);

    nv_tree(subs, 4, hosts, 2, &opts);
    fflush(stdout);
    (void)dup2(saved_stdout, STDOUT_FILENO);
    close(saved_stdout);

    char out[2048] = {};
    ssize_t got = read(pipe_fds[0], out, sizeof out - 1U);
    close(pipe_fds[0]);
    EXPECT_TRUE(got > 0);

    const char *expected =
        "network\n"
        "|-- LAN\n"
        "|   `-- 192.168.1.0/24\t[eth0]\t256 addrs\t1 up\n"
        "|       `-- 192.168.1.10\t00:11:22:33:44:55\tbox\t[Example Corp]\t{ssh}\t(this host)\n"
        "|-- VPN\n"
        "|   `-- 10.8.0.0/16\t[wg0]\t65536 addrs\n"
        "|       `-- 10.8.0.0/24\t[wg0]\t256 addrs\t1 up\n"
        "|           `-- 10.8.0.1\t-\trouter.local\t{dns}\n"
        "`-- UNREACHABLE\n"
        "    `-- 172.16.0.0/24\t[-]\t256 addrs\tNOT CONNECTED (no route)\n";
    EXPECT_STR_EQ(out, expected);
}

static void test_term_width(void) {
    unsetenv("COLUMNS");
    /* In test_unit, stdout may or may not be a tty; test COLUMNS override. */
    setenv("COLUMNS", "72", 1);
    EXPECT_TRUE(nv_term_width() == 72 || isatty(STDOUT_FILENO));
    setenv("COLUMNS", "invalid", 1);
    if (!isatty(STDOUT_FILENO))
        EXPECT_TRUE(nv_term_width() == 0);
    unsetenv("COLUMNS");
}

static void test_subnet_host_range(void) {
    uint32_t first = 0U;
    uint32_t last = 0U;

    nv_subnet_host_range(0x0a00'0005U, 32, &first, &last);
    EXPECT_U32_EQ(first, 0x0a00'0005U);
    EXPECT_U32_EQ(last, 0x0a00'0005U);

    nv_subnet_host_range(0x0a00'0000U, 31, &first, &last);
    EXPECT_U32_EQ(first, 0x0a00'0000U);
    EXPECT_U32_EQ(last, 0x0a00'0001U);

    nv_subnet_host_range(0xffff'fffeU, 31, &first, &last);
    EXPECT_U32_EQ(first, 0xffff'fffeU);
    EXPECT_U32_EQ(last, 0xffff'ffffU);

    nv_subnet_host_range(0x0a00'0000U, 30, &first, &last);
    EXPECT_U32_EQ(first, 0x0a00'0001U);
    EXPECT_U32_EQ(last, 0x0a00'0002U);

    nv_subnet_host_range(0xc0a8'0105U, 24, &first, &last);
    EXPECT_U32_EQ(first, 0xc0a8'0101U);
    EXPECT_U32_EQ(last, 0xc0a8'01feU);

    nv_subnet_host_range(0x0000'0000U, 0, &first, &last);
    EXPECT_U32_EQ(first, 0x0000'0001U);
    EXPECT_U32_EQ(last, 0xffff'fffeU);
}

static char *capture_tree_to_tempfile(const struct nv_subnet *subs, int sub_count,
                                      struct nv_host *hosts, int host_count,
                                      const struct nv_opts *opts) {
    char tmpl[] = "/tmp/netvis-tree-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return nullptr;
    (void)unlink(tmpl);

    fflush(stdout);
    int saved_stdout = dup(STDOUT_FILENO);
    if (saved_stdout < 0 || dup2(fd, STDOUT_FILENO) < 0) {
        if (saved_stdout >= 0)
            close(saved_stdout);
        close(fd);
        return nullptr;
    }

    nv_tree(subs, sub_count, hosts, host_count, opts);
    fflush(stdout);
    (void)dup2(saved_stdout, STDOUT_FILENO);
    close(saved_stdout);

    off_t size = lseek(fd, 0, SEEK_END);
    if (size < 0 || lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        return nullptr;
    }

    char *buf = calloc((size_t)size + 1U, 1U);
    if (buf == nullptr) {
        close(fd);
        return nullptr;
    }

    size_t total = 0U;
    while (total < (size_t)size) {
        ssize_t got = read(fd, buf + total, (size_t)size - total);
        if (got <= 0)
            break;
        total += (size_t)got;
    }
    close(fd);
    buf[total] = '\0';
    return buf;
}

static void test_tree_large_subnet(void) {
    constexpr int HOST_COUNT = 1'500;
    struct nv_subnet sub = {
        .iface = "eth0", .kind = NV_KIND_LAN, .net = 0x0a00'0000U, .prefix_len = 20,
    };
    struct nv_host *hosts = calloc((size_t)HOST_COUNT, sizeof *hosts);
    EXPECT_TRUE(hosts != nullptr);
    if (hosts == nullptr)
        return;

    for (int i = 0; i < HOST_COUNT; i++) {
        hosts[i].sub_index = 0;
        hosts[i].ip = 0x0a00'0001U + (uint32_t)i;
        snprintf(hosts[i].mac, sizeof hosts[i].mac, "-");
        snprintf(hosts[i].name, sizeof hosts[i].name, "h%d", i + 1);
        snprintf(hosts[i].vendor, sizeof hosts[i].vendor, "-");
        snprintf(hosts[i].svc, sizeof hosts[i].svc, "-");
    }

    struct nv_opts opts = { .ascii = true };
    char *out = capture_tree_to_tempfile(&sub, 1, hosts, HOST_COUNT, &opts);
    EXPECT_TRUE(out != nullptr);
    if (out != nullptr) {
        EXPECT_TRUE(strstr(out, "1500 up") != nullptr);
        EXPECT_TRUE(strstr(out, "10.0.0.1  \t") != nullptr);
        EXPECT_TRUE(strstr(out, "10.0.5.220\t") != nullptr);
        free(out);
    }
    free(hosts);
}

static void test_tree_cross_interface_isolation(void) {
    struct nv_subnet subs[3] = {
        { .iface = "wg0", .kind = NV_KIND_VPN, .net = 0x0a08'0000U, .prefix_len = 16 },
        { .iface = "wg1", .kind = NV_KIND_VPN, .net = 0x0a08'0000U, .prefix_len = 16 },
        { .iface = "wg0", .kind = NV_KIND_VPN, .net = 0x0a08'0100U, .prefix_len = 24 },
    };
    struct nv_host hosts[1] = {
        {
            .sub_index = 2, .ip = 0x0a08'0105U, .mac = "-",
            .name = "peer", .vendor = "-", .svc = "-",
        },
    };
    struct nv_opts opts = { .ascii = true };
    char *out = capture_tree_to_tempfile(subs, 3, hosts, 1, &opts);
    EXPECT_TRUE(out != nullptr);
    if (out != nullptr) {
        const char *expected =
            "network\n"
            "`-- VPN\n"
            "    |-- 10.8.0.0/16\t[wg0]\t65536 addrs\n"
            "    |   `-- 10.8.1.0/24\t[wg0]\t256 addrs\t1 up\n"
            "    |       `-- 10.8.1.5\t-\tpeer\n"
            "    `-- 10.8.0.0/16\t[wg1]\t65536 addrs\tno hosts seen\n";
        EXPECT_STR_EQ(out, expected);
        free(out);
    }
}

static void test_dns_ptr_codec_and_hosts(void) {
    uint8_t query[128] = {};
    size_t qlen = nv_dns_build_ptr_query(0xc0a8'010aU, 0x1234U, query, sizeof query);
    EXPECT_TRUE(qlen == 43U);
    EXPECT_TRUE(query[0] == 0x12U && query[1] == 0x34U);
    /* QNAME: 2"10" 1"1" 3"168" 3"192" 7"in-addr" 4"arpa" 0 */
    static constexpr uint8_t EXPECTED_QNAME[] = {
        2, '1', '0', 1, '1', 3, '1', '6', '8', 3, '1', '9', '2',
        7, 'i', 'n', '-', 'a', 'd', 'd', 'r', 4, 'a', 'r', 'p', 'a', 0,
        0x00, 0x0c, 0x00, 0x01,
    };
    EXPECT_TRUE(qlen == 12U + sizeof EXPECTED_QNAME);
    EXPECT_TRUE(memcmp(query + 12U, EXPECTED_QNAME, sizeof EXPECTED_QNAME) == 0);

    /* Valid compressed PTR response with trailing dot: router.local. */
    uint8_t resp[128] = {};
    memcpy(resp, query, qlen);
    resp[2] = 0x81U; /* QR=1, RD=1 */
    resp[3] = 0x80U; /* RA=1, RCODE=0 */
    resp[6] = 0x00U;
    resp[7] = 0x01U; /* ANCOUNT=1 */
    size_t pos = qlen;
    /* Answer owner = pointer to question at offset 12 (0xc00c) */
    resp[pos++] = 0xc0U; resp[pos++] = 0x0cU;
    resp[pos++] = 0x00U; resp[pos++] = 0x0cU; /* TYPE=PTR */
    resp[pos++] = 0x00U; resp[pos++] = 0x01U; /* CLASS=IN */
    resp[pos++] = 0x00U; resp[pos++] = 0x00U; resp[pos++] = 0x00U; resp[pos++] = 0x3cU; /* TTL */
    /* RDATA: 6"router" 5"local" 0 */
    resp[pos++] = 0x00U; resp[pos++] = 0x0eU; /* RDLENGTH=14 */
    static constexpr uint8_t RDATA[] = {
        6, 'r', 'o', 'u', 't', 'e', 'r', 5, 'l', 'o', 'c', 'a', 'l', 0,
    };
    memcpy(resp + pos, RDATA, sizeof RDATA);
    pos += sizeof RDATA;

    char name[NV_NAME_MAX] = {};
    EXPECT_TRUE(nv_dns_parse_ptr_response(resp, pos, 0x1234U, name, sizeof name) == NV_DNS_OK);
    EXPECT_STR_EQ(name, "router.local");

    /* TXID mismatch */
    EXPECT_TRUE(nv_dns_parse_ptr_response(resp, pos, 0x9999U, name, sizeof name) == NV_DNS_ERROR);

    /* Truncated packet */
    EXPECT_TRUE(nv_dns_parse_ptr_response(resp, 8U, 0x1234U, name, sizeof name) == NV_DNS_ERROR);

    /* NXDOMAIN */
    uint8_t nx[128] = {};
    memcpy(nx, resp, qlen);
    nx[3] = 0x83U; /* RCODE=3 */
    nx[7] = 0x00U;
    EXPECT_TRUE(nv_dns_parse_ptr_response(nx, qlen, 0x1234U, name, sizeof name) == NV_DNS_NXDOMAIN);

    /* Circular compression pointer loop */
    uint8_t loop[128] = {};
    memcpy(loop, resp, qlen);
    size_t lpos = qlen;
    loop[lpos++] = 0xc0U; loop[lpos++] = 0x0cU;
    loop[lpos++] = 0x00U; loop[lpos++] = 0x0cU;
    loop[lpos++] = 0x00U; loop[lpos++] = 0x01U;
    loop[lpos++] = 0x00U; loop[lpos++] = 0x00U; loop[lpos++] = 0x00U; loop[lpos++] = 0x3cU;
    loop[lpos++] = 0x00U; loop[lpos++] = 0x02U;
    uint16_t self_ptr = (uint16_t)(0xc000U | lpos);
    loop[lpos++] = (uint8_t)(self_ptr >> 8U);
    loop[lpos++] = (uint8_t)(self_ptr & 0xffU);
    EXPECT_TRUE(nv_dns_parse_ptr_response(loop, lpos, 0x1234U, name, sizeof name) == NV_DNS_NXDOMAIN);

    /* Reject tab/control character inside PTR label */
    uint8_t bad_char[128] = {};
    memcpy(bad_char, resp, pos);
    bad_char[qlen + 12U + 2U] = '\t';
    EXPECT_TRUE(nv_dns_parse_ptr_response(bad_char, pos, 0x1234U, name, sizeof name) == NV_DNS_NXDOMAIN);

    /* /etc/hosts loader */
    char tmpl[] = "/tmp/netvis-hosts-XXXXXX";
    int fd = mkstemp(tmpl);
    EXPECT_TRUE(fd >= 0);
    if (fd >= 0) {
        const char *content =
            "# comment line\n"
            "192.168.1.1\trouter.lan # inline comment\n"
            "192.168.1.2   nas.lan nas-alias\n"
            "fe80::1       ipv6.lan\n";
        EXPECT_TRUE(write(fd, content, strlen(content)) == (ssize_t)strlen(content));
        close(fd);

        struct nv_host hosts[3] = {
            { .ip = 0xc0a8'0101U, .name = "-" },
            { .ip = 0xc0a8'0102U, .name = "-" },
            { .ip = 0xc0a8'0103U, .name = "-" },
        };
        nv_load_etc_hosts(tmpl, hosts, 3);
        (void)unlink(tmpl);
        EXPECT_STR_EQ(hosts[0].name, "router.lan");
        EXPECT_STR_EQ(hosts[1].name, "nas.lan");
        EXPECT_STR_EQ(hosts[2].name, "-");
    }
}

static void test_dns_bounded_timeout(void) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    EXPECT_TRUE(sock >= 0);
    if (sock < 0)
        return;

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = 0,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    EXPECT_TRUE(bind(sock, (const struct sockaddr *)&addr, sizeof addr) == 0);
    socklen_t len = sizeof addr;
    EXPECT_TRUE(getsockname(sock, (struct sockaddr *)&addr, &len) == 0);
    uint16_t port = ntohs(addr.sin_port);

    struct nv_host hosts[2] = {
        { .ip = 0xc000'0201U, .name = "-" },
        { .ip = 0xc000'0202U, .name = "-" },
    };
    long start = nv_now_ms();
    nv_dns_resolve_server("127.0.0.1", port, hosts, 2, 150);
    long elapsed = nv_now_ms() - start;
    close(sock);

    EXPECT_TRUE(elapsed < 1'000L);
    EXPECT_STR_EQ(hosts[0].name, "-");
    EXPECT_STR_EQ(hosts[1].name, "-");
}

static bool write_stub_script(const char *dir, const char *body, char *out_path, size_t cap) {
    int n = snprintf(out_path, cap, "%s/avahi-browse", dir);
    if (n <= 0 || (size_t)n >= cap)
        return false;
    FILE *f = fopen(out_path, "w");
    if (f == nullptr)
        return false;
    fputs(body, f);
    fclose(f);
    return chmod(out_path, 0755) == 0;
}

static void test_avahi_bounded_timeout_and_parse(void) {
    char dir_tmpl[] = "/tmp/netvis-avahi-XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    EXPECT_TRUE(dir != nullptr);
    if (dir == nullptr)
        return;

    const char *orig_path = getenv("PATH");
    char saved_path[4096] = {};
    if (orig_path != nullptr)
        snprintf(saved_path, sizeof saved_path, "%s", orig_path);

    char new_path[4096] = {};
    snprintf(new_path, sizeof new_path, "%s:%s", dir, saved_path);
    EXPECT_TRUE(setenv("PATH", new_path, 1) == 0);

    char script_path[256] = {};
    EXPECT_TRUE(write_stub_script(dir, "#!/bin/sh\nexec sleep 30\n",
                                  script_path, sizeof script_path));

    struct nv_host hosts[1] = {
        { .ip = 0xc0a8'0109U, .name = "-", .svc = "-" },
    };
    long start = nv_now_ms();
    nv_enrich_avahi_timeout(hosts, 1, 150);
    long elapsed = nv_now_ms() - start;
    EXPECT_TRUE(elapsed < 1'500L);
    EXPECT_STR_EQ(hosts[0].name, "-");

    /* Valid IPv4 avahi-browse -arpt output */
    const char *ok_script =
        "#!/bin/sh\n"
        "printf '=;eth0;IPv4;My\\032Box;_ssh._tcp;local;mybox.local;192.168.1.9;22;\"\"\n'\n";
    EXPECT_TRUE(write_stub_script(dir, ok_script, script_path, sizeof script_path));
    nv_enrich_avahi_timeout(hosts, 1, 1'000);
    EXPECT_STR_EQ(hosts[0].name, "mybox.local");
    EXPECT_STR_EQ(hosts[0].svc, "ssh");

    /* Passive mode must skip Avahi even when a hanging binary is on PATH */
    EXPECT_TRUE(write_stub_script(dir, "#!/bin/sh\nexec sleep 30\n",
                                  script_path, sizeof script_path));
    struct nv_host passive_hosts[1] = {
        { .ip = 0x7f00'0001U, .mac = "a6:ce:3e:9b:42:6d", .name = "-", .svc = "-" },
    };
    struct nv_opts passive_opts = { .no_probe = true };
    start = nv_now_ms();
    nv_enrich(passive_hosts, 1, &passive_opts);
    elapsed = nv_now_ms() - start;
    EXPECT_TRUE(elapsed < 1'000L);
    EXPECT_STR_EQ(passive_hosts[0].vendor, "(random-mac)");
    EXPECT_STR_EQ(passive_hosts[0].svc, "-");

    if (orig_path != nullptr)
        setenv("PATH", saved_path, 1);
    else
        unsetenv("PATH");
    (void)unlink(script_path);
    (void)rmdir(dir);
}

static void test_oui_single_pass(void) {
    char tmpl[] = "/tmp/netvis-oui-XXXXXX";
    int fd = mkstemp(tmpl);
    EXPECT_TRUE(fd >= 0);
    if (fd < 0)
        return;

    const char *content =
        "00-11-22   (hex)\t\tAlpha Corp\n"
        "00-AA-BB   (hex)\t\tBeta Networks\n";
    EXPECT_TRUE(write(fd, content, strlen(content)) == (ssize_t)strlen(content));
    close(fd);

    struct nv_host hosts[5] = {
        { .mac = "00:11:22:33:44:55" },
        { .mac = "00:11:22:aa:bb:cc" },
        { .mac = "00:aa:bb:01:02:03" },
        { .mac = "a6:ce:3e:9b:42:6d" },
        { .mac = "-" },
    };
    nv_resolve_oui_file(tmpl, hosts, 5);
    EXPECT_STR_EQ(hosts[0].vendor, "Alpha Corp");
    EXPECT_STR_EQ(hosts[1].vendor, "Alpha Corp");
    EXPECT_STR_EQ(hosts[2].vendor, "Beta Networks");
    EXPECT_STR_EQ(hosts[3].vendor, "(random-mac)");
    EXPECT_STR_EQ(hosts[4].vendor, "-");

    struct nv_host missing[2] = {
        { .mac = "00:11:22:33:44:55" },
        { .mac = "a6:ce:3e:9b:42:6d" },
    };
    nv_resolve_oui_file(nullptr, missing, 2);
    EXPECT_STR_EQ(missing[0].vendor, "-");
    EXPECT_STR_EQ(missing[1].vendor, "(random-mac)");

    (void)unlink(tmpl);
}

int main(void) {
    test_prefix_mask();
    test_ipstr_and_kinds();
    test_macro_single_eval_and_countof();
    test_parsers();
    test_trim_eol();
    test_ifaces_validation();
    test_sanitize_banner();
    test_http_banner();
    test_tls_cn();
    test_merge_services();
    test_enrich_vendor_only();
    test_tree_render();
    test_term_width();
    test_subnet_host_range();
    test_tree_large_subnet();
    test_tree_cross_interface_isolation();
    test_dns_ptr_codec_and_hosts();
    test_dns_bounded_timeout();
    test_avahi_bounded_timeout_and_parse();
    test_oui_single_pass();

    if (tests_failed > 0) {
        fprintf(stderr, "Unit tests: %d failed / %d assertions\n", tests_failed, tests_run);
        return 1;
    }
    printf("Unit tests: OK (%d assertions)\n", tests_run);
    return 0;
}
