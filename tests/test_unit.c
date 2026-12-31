#include "../src/netvis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

    if (tests_failed > 0) {
        fprintf(stderr, "Unit tests: %d failed / %d assertions\n", tests_failed, tests_run);
        return 1;
    }
    printf("Unit tests: OK (%d assertions)\n", tests_run);
    return 0;
}
