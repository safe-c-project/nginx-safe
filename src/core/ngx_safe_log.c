/*
 * The checked side of ngx_safe_log.h: match each conversion of a format to
 * its tagged argument, then hand nginx's formatter one conversion at a time
 * with the C type that conversion reads. Built with -fsafe-c in the safe build.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include "ngx_safe_log.h"


/* the longest conversion kept: "%" and a few flags, a width and the letter */
#define NGX_SAFE_SPEC_LEN  16


/* with ownership checking off the variadic calls need nothing unsafe */
#ifdef __SAFE_C__
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif


/* the tag a conversion's argument must have; NONE if it takes none we know */
static ngx_safe_arg_kind_e
ngx_safe_arg_kind(u_char c, ngx_uint_t unsig, ngx_uint_t star)
{
    if (star) {
        return (c == 's' && !unsig) ? NGX_SAFE_ARG_BYTES : NGX_SAFE_ARG_NONE;
    }

    switch (c) {

    case 'V':
        return unsig ? NGX_SAFE_ARG_NONE : NGX_SAFE_ARG_STR;
    case 's':
        return unsig ? NGX_SAFE_ARG_NONE : NGX_SAFE_ARG_CSTR;
    case 'i':
        return unsig ? NGX_SAFE_ARG_UINT : NGX_SAFE_ARG_INT;
    case 'd':
        return unsig ? NGX_SAFE_ARG_CUINT : NGX_SAFE_ARG_CINT;
    case 'D':
        return unsig ? NGX_SAFE_ARG_UINT32 : NGX_SAFE_ARG_INT32;
    case 'L':
        return unsig ? NGX_SAFE_ARG_UINT64 : NGX_SAFE_ARG_INT64;
    case 'z':
        return unsig ? NGX_SAFE_ARG_SIZE : NGX_SAFE_ARG_SSIZE;
    case 'O':
        return unsig ? NGX_SAFE_ARG_NONE : NGX_SAFE_ARG_OFF;
    case 'T':
        return unsig ? NGX_SAFE_ARG_NONE : NGX_SAFE_ARG_TIME;
    case 'M':
        return unsig ? NGX_SAFE_ARG_NONE : NGX_SAFE_ARG_MSEC;
    case 'P':
        return unsig ? NGX_SAFE_ARG_NONE : NGX_SAFE_ARG_PID;
    case 'l':
        return unsig ? NGX_SAFE_ARG_ULONG : NGX_SAFE_ARG_LONG;
    case 'A':
        return unsig ? NGX_SAFE_ARG_UATOMIC : NGX_SAFE_ARG_ATOMIC;
    default:
        return NGX_SAFE_ARG_NONE;
    }
}


/*
 * One conversion into buf..last by nginx's formatter. spec is one conversion
 * and its NUL (sl bytes), whose argument kind ngx_safe_arg_kind matched
 * to a->kind; each case passes the C type nginx reads for that conversion,
 * so '...' gets exactly what the conversion takes.
 * __unsafe: nginx's formatter is variadic.
 */
__unsafe static size_t
ngx_safe_put(u_char *__counted_by(max) buf, size_t max,
    const char *__counted_by(sl) spec, size_t sl, const ngx_safe_arg_t *a)
{
    u_char  *p, *last;

    p = buf;
    last = buf + max;

    {
        switch (a->kind) {

        case NGX_SAFE_ARG_NONE:
            p = ngx_slprintf(buf, last, spec);
            break;
        case NGX_SAFE_ARG_STR:
            p = ngx_slprintf(buf, last, spec, (ngx_str_t *) a->p);
            break;
        case NGX_SAFE_ARG_CSTR:
            p = ngx_slprintf(buf, last, spec, (u_char *) a->p);
            break;
        case NGX_SAFE_ARG_BYTES:
            p = ngx_slprintf(buf, last, spec, a->len, (u_char *) a->p);
            break;
        case NGX_SAFE_ARG_INT:
            p = ngx_slprintf(buf, last, spec, (ngx_int_t) a->i);
            break;
        case NGX_SAFE_ARG_UINT:
            p = ngx_slprintf(buf, last, spec, (ngx_uint_t) a->u);
            break;
        case NGX_SAFE_ARG_CINT:
            p = ngx_slprintf(buf, last, spec, (int) a->i);
            break;
        case NGX_SAFE_ARG_CUINT:
            p = ngx_slprintf(buf, last, spec, (unsigned int) a->u);
            break;
        case NGX_SAFE_ARG_INT32:
            p = ngx_slprintf(buf, last, spec, (int32_t) a->i);
            break;
        case NGX_SAFE_ARG_UINT32:
            p = ngx_slprintf(buf, last, spec, (uint32_t) a->u);
            break;
        case NGX_SAFE_ARG_INT64:
            p = ngx_slprintf(buf, last, spec, (int64_t) a->i);
            break;
        case NGX_SAFE_ARG_UINT64:
            p = ngx_slprintf(buf, last, spec, (uint64_t) a->u);
            break;
        case NGX_SAFE_ARG_SSIZE:
            p = ngx_slprintf(buf, last, spec, (ssize_t) a->i);
            break;
        case NGX_SAFE_ARG_SIZE:
            p = ngx_slprintf(buf, last, spec, (size_t) a->u);
            break;
        case NGX_SAFE_ARG_ATOMIC:
            p = ngx_slprintf(buf, last, spec, (ngx_atomic_int_t) a->i);
            break;
        case NGX_SAFE_ARG_UATOMIC:
            p = ngx_slprintf(buf, last, spec, (ngx_atomic_uint_t) a->u);
            break;
        case NGX_SAFE_ARG_LONG:
            p = ngx_slprintf(buf, last, spec, (long) a->i);
            break;
        case NGX_SAFE_ARG_ULONG:
            p = ngx_slprintf(buf, last, spec, (unsigned long) a->u);
            break;
        case NGX_SAFE_ARG_OFF:
            p = ngx_slprintf(buf, last, spec, (off_t) a->i);
            break;
        case NGX_SAFE_ARG_TIME:
            p = ngx_slprintf(buf, last, spec, (time_t) a->i);
            break;
        case NGX_SAFE_ARG_MSEC:
            p = ngx_slprintf(buf, last, spec, (ngx_msec_t) a->u);
            break;
        case NGX_SAFE_ARG_PID:
            p = ngx_slprintf(buf, last, spec, (ngx_pid_t) a->i);
            break;
        }
    }

    return (size_t) (p - buf);
}


/*
 * fmt with args into the max bytes at buf, as ngx_vslprintf would; *out is
 * the length. NGX_ERROR, with nothing formatted past the mismatch, when a
 * conversion and its argument differ, a conversion is not one listed in
 * ngx_safe_log.h, or the counts differ. args[0] is the NONE that leads the
 * list.
 */
static ngx_int_t
ngx_safe_format(u_char *__counted_by(max) buf, size_t max,
    const char *__null_terminated fmt,
    const ngx_safe_arg_t *__counted_by(n) args, size_t n, size_t *out)
{
    u_char                c;
    char                  spec[NGX_SAFE_SPEC_LEN];
    size_t                len, k, sl;
    ngx_uint_t            unsig, star;
    const char           *__null_terminated p;
    ngx_safe_arg_kind_e   kind;

    len = 0;
    k = 1;
    p = fmt;

    while (*p) {

        if (*p != '%') {
            if (len < max) {
                buf[len++] = (u_char) *p;
            }

            p++;
            continue;
        }

        sl = 0;
        spec[sl++] = *p++;
        unsig = 0;
        star = 0;

        /* nginx's flags: zero pad, width, unsigned, hex, '*' length */
        while (*p == '0' || (*p >= '1' && *p <= '9') || *p == 'u'
               || *p == 'x' || *p == 'X' || *p == '*')
        {
            if (*p == 'u') {
                unsig = 1;

            } else if (*p == '*') {
                star = 1;
            }

            if (sl >= NGX_SAFE_SPEC_LEN - 2) {
                return NGX_ERROR;
            }

            spec[sl++] = *p++;
        }

        c = (u_char) *p;

        if (c == '\0') {
            return NGX_ERROR;
        }

        spec[sl++] = *p++;
        spec[sl] = '\0';

        if (c == '%' || c == 'Z' || c == 'N') {
            if (sl != 2) {
                return NGX_ERROR;
            }

            kind = NGX_SAFE_ARG_NONE;

        } else {
            kind = ngx_safe_arg_kind(c, unsig, star);

            if (kind == NGX_SAFE_ARG_NONE || k >= n || args[k].kind != kind
                || ((kind == NGX_SAFE_ARG_STR || kind == NGX_SAFE_ARG_CSTR)
                    && args[k].p == 0))
            {
                return NGX_ERROR;
            }
        }

        len += ngx_safe_put(buf + len, max - len, spec, sl + 1,
                            kind == NGX_SAFE_ARG_NONE ? &args[0] : &args[k]);

        if (kind != NGX_SAFE_ARG_NONE) {
            k++;
        }
    }

    if (k != n) {
        return NGX_ERROR;
    }

    *out = len;

    return NGX_OK;
}


/* __unsafe: variadic calls; each format reads what it is passed */
__unsafe static void
ngx_safe_log_mismatch(const ngx_log_t *log, const char *__null_terminated fmt)
{
    ngx_log_error(NGX_LOG_ALERT, (ngx_log_t *) log, 0,
                  "ngx_safe_log: arguments do not match \"%s\"", fmt);
}


/* "%*s" copies the message as it is, so the line is ngx_log_error's; the log is
   only read (ngx_log_error_core and the log handlers write nothing to it) */
__unsafe static void
ngx_safe_log_emit(ngx_uint_t level, const ngx_log_t *log, ngx_err_t err,
    u_char *__counted_by(len) msg, size_t len)
{
    ngx_log_error_core(level, (ngx_log_t *) log, err, "%*s", len, msg);
}


__unsafe static void
ngx_safe_conf_log_emit(ngx_uint_t level, ngx_conf_t *cf, ngx_err_t err,
    u_char *__counted_by(len) msg, size_t len)
{
    ngx_conf_log_error(level, cf, err, "%*s", len, msg);
}


void
ngx_safe_log_args(ngx_uint_t level, const ngx_log_t *log, ngx_err_t err,
    const char *__null_terminated fmt,
    const ngx_safe_arg_t *__counted_by(n) args, size_t n)
{
    size_t  len;
    u_char  msg[NGX_MAX_ERROR_STR];

    if (log->log_level < level) {
        return;
    }

    if (ngx_safe_format(msg, sizeof(msg), fmt, args, n, &len) != NGX_OK) {
        ngx_safe_log_mismatch(log, fmt);
        return;
    }

    ngx_safe_log_emit(level, log, err, msg, len);
}


void
ngx_safe_conf_log_args(ngx_uint_t level, ngx_conf_t *cf, ngx_err_t err,
    const char *__null_terminated fmt,
    const ngx_safe_arg_t *__counted_by(n) args, size_t n)
{
    size_t  len;
    u_char  msg[NGX_MAX_CONF_ERRSTR];

    if (ngx_safe_format(msg, sizeof(msg), fmt, args, n, &len) != NGX_OK) {
        ngx_safe_log_mismatch(cf->log, fmt);
        return;
    }

    ngx_safe_conf_log_emit(level, cf, err, msg, len);
}


size_t
ngx_safe_snprintf_args(u_char *__counted_by(max) buf, size_t max,
    const char *__null_terminated fmt,
    const ngx_safe_arg_t *__counted_by(n) args, size_t n)
{
    size_t  len;

    if (ngx_safe_format(buf, max, fmt, args, n, &len) != NGX_OK) {
        return 0;
    }

    return len;
}
