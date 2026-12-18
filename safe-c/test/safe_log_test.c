/*
 * ngx_safe_log's formatter against nginx's own: each case formats with
 * ngx_snprintf and with NGX_SAFE_SNPRINTF and compares the bytes; each
 * mismatch case must format nothing. Linked with the safe build's objects
 * (safe-log.sh), entry point safe_log_test_main.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_safe_log.h"

static int  failed, passed;

#define SAME(fmt, tags, ...)                                                  \
    do {                                                                      \
        u_char  a[256], b[256];                                               \
        size_t  la, lb;                                                       \
        la = ngx_snprintf(a, sizeof(a), fmt, __VA_ARGS__) - a;                \
        NGX_SAFE_SNPRINTF(&lb, b, sizeof(b), fmt, tags);                      \
        if (la == lb && ngx_memcmp(a, b, la) == 0) { passed++; }              \
        else { failed++; printf("DIFF %s: [%.*s] vs [%.*s]\n", fmt,           \
                                (int) la, a, (int) lb, b); }                  \
    } while (0)

#define REFUSED(fmt, ...)                                                     \
    do {                                                                      \
        u_char  b[64];                                                        \
        size_t  lb;                                                           \
        NGX_SAFE_SNPRINTF(&lb, b, sizeof(b), fmt, ##__VA_ARGS__);             \
        if (lb == 0) { passed++; }                                            \
        else { failed++; printf("NOT REFUSED %s\n", fmt); }                   \
    } while (0)

#define T(...) __VA_ARGS__

int
safe_log_test_main(void)
{
    ngx_str_t  s = ngx_string("name.mp4");
    u_char     n[] = "/tmp/x";
    u_char     small[5];
    size_t     l;

    SAME("%s \"%s\" failed", T(NGX_SAFE_CSTR("open()"), NGX_SAFE_CSTR((char *) n)), "open()", n);
    SAME("chown(\"%s\", %d) failed", T(NGX_SAFE_CSTR((char *) n), NGX_SAFE_CINT((ngx_uid_t) 501)), n, (ngx_uid_t) 501);
    SAME("has written only %z of %O to %s", T(NGX_SAFE_SSIZE(-3), NGX_SAFE_OFF((off_t) 1 << 40), NGX_SAFE_CSTR((char *) n)), (ssize_t) -3, (off_t) 1 << 40, n);
    SAME("invalid value \"%V\"", T(NGX_SAFE_STR(&s)), &s);
    SAME("used in %s:%ui and", T(NGX_SAFE_CSTR("f.conf"), NGX_SAFE_UINT(12)), "f.conf", (ngx_uint_t) 12);
    SAME("%010uD%Z", T(NGX_SAFE_UINT32(42)), (uint32_t) 42);
    SAME("%*s.%010uD%Z", T(NGX_SAFE_BYTES(s.data, 4), NGX_SAFE_UINT32(4294967295u)), (size_t) 4, s.data, (uint32_t) 4294967295u);
    SAME("\"%s\" mp4 atom is too small:%uL", T(NGX_SAFE_CSTR("a"), NGX_SAFE_UINT64(18446744073709551615ull)), "a", (uint64_t) 18446744073709551615ull);
    SAME("read only %z of %z from \"%s\"", T(NGX_SAFE_SSIZE(1), NGX_SAFE_SSIZE(2), NGX_SAFE_CSTR("f")), (ssize_t) 1, (ssize_t) 2, "f");
    SAME("%ui %i %d %ud %D %L %uz %T %M %P %xi %08Xd 100%%", T(NGX_SAFE_UINT(7), NGX_SAFE_INT(-7), NGX_SAFE_CINT(-1), NGX_SAFE_CUINT(4000000000u), NGX_SAFE_INT32(-5), NGX_SAFE_INT64(-9), NGX_SAFE_SIZE(99), NGX_SAFE_TIME(1700000000), NGX_SAFE_MSEC(250), NGX_SAFE_PID(123), NGX_SAFE_INT(255), NGX_SAFE_CINT(48879)),
         (ngx_uint_t) 7, (ngx_int_t) -7, -1, 4000000000u, (int32_t) -5, (int64_t) -9, (size_t) 99, (time_t) 1700000000, (ngx_msec_t) 250, (ngx_pid_t) 123, (ngx_int_t) 255, 48879);
    SAME("client login failed: \"%V\"", T(NGX_SAFE_STR(&s)), &s);

    /* nginx's truncation: both stop at the end of the buffer */
    l = ngx_snprintf(small, sizeof(small), "%V", &s) - small;
    {
        size_t  lb;
        u_char  b2[5];
        NGX_SAFE_SNPRINTF(&lb, b2, sizeof(b2), "%V", NGX_SAFE_STR(&s));
        if (l == lb && ngx_memcmp(small, b2, l) == 0) { passed++; } else { failed++; printf("DIFF truncation\n"); }
    }

    REFUSED("%V", NGX_SAFE_UINT(1));
    REFUSED("%s", NGX_SAFE_STR(&s));
    REFUSED("%ui", NGX_SAFE_INT(1));
    REFUSED("%uL", NGX_SAFE_UINT(1));
    REFUSED("%d %d", NGX_SAFE_CINT(1));
    REFUSED("%d", NGX_SAFE_CINT(1), NGX_SAFE_CINT(2));
    REFUSED("%p", NGX_SAFE_UINT(1));
    REFUSED("%f", NGX_SAFE_UINT(1));
    REFUSED("%*V", NGX_SAFE_STR(&s));
    REFUSED("%");
    REFUSED("%V", NGX_SAFE_CSTR(NULL));

    printf("safe_log_test: %d passed, %d failed\n", passed, failed);
    exit(failed != 0);
}
