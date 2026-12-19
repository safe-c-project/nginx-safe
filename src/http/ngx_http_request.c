
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


/*
 * Safe C port (nginx 1.31.8). Who owns what:
 *
 * - A connection is a slot of cycle->connections, never freed; its pool is
 *   owned by c->pool and destroyed by ngx_http_close_connection.
 * - c->data is the ngx_http_connection_t (a block of c->pool) between
 *   requests and the active request during one. ngx_http_conn_hc() and
 *   ngx_http_conn_request() (ngx_http_safe.h) read it as a borrow of c,
 *   checked by c itself: the request free clears the handle before the pool
 *   goes, so the lookup is null afterwards and every caller tests it
 *   (CVE-2026-137663). Any call later passed c (closing it, running posted
 *   requests, making a request) ends that borrow.
 * - A request is the first block of its own pool (subrequests are blocks of
 *   their main request's pool). r->main, r->parent, r->header_in and every
 *   pointer read from r are borrows of r: a call passed r (finalize, close,
 *   terminate, post_action, ...) ends them, and they are read again after.
 *   What frees the main request is its count reaching zero, which the checker
 *   cannot see; the count drops only through ngx_http_main_unref, which
 *   stops below zero, and the free itself is ngx_http_request_pool_free
 *   (trusted).
 * - Functions that free a request and then still need its connection
 *   (closing the request, keepalive) take the connection and find the
 *   request from it, so the connection outlives what they free.
 * - Configuration (srv/loc/main confs, addr_conf) outlives every request of a
 *   worker and is only read here, so it is reached as _Static.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_safe_types.h"
#include "ngx_safe_log.h"
#include "ngx_http_safe.h"


static void ngx_http_wait_request_handler(ngx_event_t *ev);
static ngx_http_request_t *_Nullable ngx_http_alloc_request(
    ngx_connection_t *c);
static void ngx_http_process_request_line(ngx_event_t *rev);
static void ngx_http_process_request_headers(ngx_event_t *rev);
static ssize_t ngx_http_read_request_header(ngx_http_request_t *r);
static ngx_int_t ngx_http_alloc_large_header_buffer(ngx_http_request_t *r,
    ngx_uint_t request_line);

static ngx_int_t ngx_http_process_header_line(ngx_http_request_t *r,
    ngx_table_elt_t *h, ngx_uint_t offset);
static ngx_int_t ngx_http_process_unique_header_line(ngx_http_request_t *r,
    ngx_table_elt_t *h, ngx_uint_t offset);
static ngx_int_t ngx_http_process_host(ngx_http_request_t *r,
    ngx_table_elt_t *h, ngx_uint_t offset);
static ngx_int_t ngx_http_process_connection(ngx_http_request_t *r,
    ngx_table_elt_t *h, ngx_uint_t offset);
static ngx_int_t ngx_http_process_proxy_connection(ngx_http_request_t *r,
    ngx_table_elt_t *h, ngx_uint_t offset);
static ngx_int_t ngx_http_process_user_agent(ngx_http_request_t *r,
    ngx_table_elt_t *h, ngx_uint_t offset);

static ngx_int_t ngx_http_process_request_header(ngx_http_request_t *r);
static ngx_int_t ngx_http_read_early_body(ngx_http_request_t *r);
static ngx_http_core_srv_conf_t *_Static _Nullable
    ngx_http_find_virtual_server(const ngx_connection_t *c,
    ngx_http_virtual_names_t *_Static _Nullable virtual_names,
    ngx_str_t *host, const ngx_http_request_t *_Nullable r, ngx_int_t *rc);

static void ngx_http_request_handler(ngx_event_t *ev);
static void ngx_http_terminate_request(ngx_http_request_t *r, ngx_int_t rc);
static void ngx_http_terminate_handler(ngx_http_request_t *r);
static void ngx_http_finalize_connection(ngx_http_request_t *r);
static ngx_int_t ngx_http_set_write_handler(ngx_http_request_t *r);
static void ngx_http_writer(ngx_http_request_t *r);
static void ngx_http_request_finalizer(ngx_http_request_t *r);
static void ngx_http_close_main_request(ngx_connection_t *c, ngx_int_t rc);

static void ngx_http_set_keepalive(ngx_connection_t *c);
static void ngx_http_keepalive_handler(ngx_event_t *ev);
static void ngx_http_set_lingering_close(ngx_connection_t *c);
static void ngx_http_lingering_close_handler(ngx_event_t *ev);
static ngx_int_t ngx_http_post_action(ngx_http_request_t *r);
static ngx_int_t ngx_http_post_request_to(ngx_http_request_t *r,
    ngx_http_posted_request_t *_Unchecked _Nullable pr);
static void ngx_http_log_request(ngx_http_request_t *r);

static u_char *ngx_http_log_error(ngx_log_t *log, u_char *buf, size_t len);
static u_char *ngx_http_log_error_handler(ngx_http_request_t *r,
    ngx_http_request_t *sr, u_char *buf, size_t len);

#if (NGX_HTTP_SSL)
static void ngx_http_ssl_handshake(ngx_event_t *rev);
static void ngx_http_ssl_handshake_handler(ngx_connection_t *c);
#endif


static const char *const  ngx_http_client_errors[] = {

    /* NGX_HTTP_PARSE_INVALID_METHOD */
    "client sent invalid method",

    /* NGX_HTTP_PARSE_INVALID_REQUEST */
    "client sent invalid request",

    /* NGX_HTTP_PARSE_INVALID_VERSION */
    "client sent invalid version",

    /* NGX_HTTP_PARSE_INVALID_09_METHOD */
    "client sent invalid method in HTTP/0.9 request"
};


/* read by ngx_http_init_headers_in_hash (configuration time) and by the
   upstream modules; the handlers are this file's */
__unsafe ngx_http_header_t  ngx_http_headers_in[] = {
    { ngx_string("Host"), offsetof(ngx_http_headers_in_t, host),
                 ngx_http_process_host },

    { ngx_string("Connection"), offsetof(ngx_http_headers_in_t, connection),
                 ngx_http_process_connection },

    { ngx_string("Proxy-Connection"), 0,
                 ngx_http_process_proxy_connection },

    { ngx_string("If-Modified-Since"),
                 offsetof(ngx_http_headers_in_t, if_modified_since),
                 ngx_http_process_unique_header_line },

    { ngx_string("If-Unmodified-Since"),
                 offsetof(ngx_http_headers_in_t, if_unmodified_since),
                 ngx_http_process_unique_header_line },

    { ngx_string("If-Match"),
                 offsetof(ngx_http_headers_in_t, if_match),
                 ngx_http_process_unique_header_line },

    { ngx_string("If-None-Match"),
                 offsetof(ngx_http_headers_in_t, if_none_match),
                 ngx_http_process_unique_header_line },

    { ngx_string("User-Agent"), offsetof(ngx_http_headers_in_t, user_agent),
                 ngx_http_process_user_agent },

    { ngx_string("Referer"), offsetof(ngx_http_headers_in_t, referer),
                 ngx_http_process_header_line },

    { ngx_string("Content-Length"),
                 offsetof(ngx_http_headers_in_t, content_length),
                 ngx_http_process_unique_header_line },

    { ngx_string("Content-Range"),
                 offsetof(ngx_http_headers_in_t, content_range),
                 ngx_http_process_unique_header_line },

    { ngx_string("Content-Type"),
                 offsetof(ngx_http_headers_in_t, content_type),
                 ngx_http_process_header_line },

    { ngx_string("Range"), offsetof(ngx_http_headers_in_t, range),
                 ngx_http_process_header_line },

    { ngx_string("If-Range"),
                 offsetof(ngx_http_headers_in_t, if_range),
                 ngx_http_process_unique_header_line },

    { ngx_string("Transfer-Encoding"),
                 offsetof(ngx_http_headers_in_t, transfer_encoding),
                 ngx_http_process_unique_header_line },

    { ngx_string("TE"),
                 offsetof(ngx_http_headers_in_t, te),
                 ngx_http_process_header_line },

    { ngx_string("Expect"),
                 offsetof(ngx_http_headers_in_t, expect),
                 ngx_http_process_unique_header_line },

    { ngx_string("Upgrade"),
                 offsetof(ngx_http_headers_in_t, upgrade),
                 ngx_http_process_header_line },

#if (NGX_HTTP_GZIP || NGX_HTTP_HEADERS)
    { ngx_string("Accept-Encoding"),
                 offsetof(ngx_http_headers_in_t, accept_encoding),
                 ngx_http_process_header_line },

    { ngx_string("Via"), offsetof(ngx_http_headers_in_t, via),
                 ngx_http_process_header_line },
#endif

    { ngx_string("Authorization"),
                 offsetof(ngx_http_headers_in_t, authorization),
                 ngx_http_process_unique_header_line },

    { ngx_string("Proxy-Authorization"),
                 offsetof(ngx_http_headers_in_t, proxy_authorization),
                 ngx_http_process_unique_header_line },

    { ngx_string("Keep-Alive"), offsetof(ngx_http_headers_in_t, keep_alive),
                 ngx_http_process_header_line },

#if (NGX_HTTP_X_FORWARDED_FOR)
    { ngx_string("X-Forwarded-For"),
                 offsetof(ngx_http_headers_in_t, x_forwarded_for),
                 ngx_http_process_header_line },
#endif

#if (NGX_HTTP_REALIP)
    { ngx_string("X-Real-IP"),
                 offsetof(ngx_http_headers_in_t, x_real_ip),
                 ngx_http_process_header_line },
#endif

#if (NGX_HTTP_HEADERS)
    { ngx_string("Accept"), offsetof(ngx_http_headers_in_t, accept),
                 ngx_http_process_header_line },

    { ngx_string("Accept-Language"),
                 offsetof(ngx_http_headers_in_t, accept_language),
                 ngx_http_process_header_line },
#endif

#if (NGX_HTTP_DAV)
    { ngx_string("Depth"), offsetof(ngx_http_headers_in_t, depth),
                 ngx_http_process_header_line },

    { ngx_string("Destination"), offsetof(ngx_http_headers_in_t, destination),
                 ngx_http_process_header_line },

    { ngx_string("Overwrite"), offsetof(ngx_http_headers_in_t, overwrite),
                 ngx_http_process_header_line },

    { ngx_string("Date"), offsetof(ngx_http_headers_in_t, date),
                 ngx_http_process_header_line },
#endif

    { ngx_string("Cookie"), offsetof(ngx_http_headers_in_t, cookie),
                 ngx_http_process_header_line },

    { ngx_null_string, 0, NULL }
};


/* ---- connection and request handles ---- */


NGX_LOG_DATA_OF(ngx_http_log_ctx, ngx_http_log_ctx_t)
NGX_LIST_OF(ngx_http_header_list, ngx_table_elt_t)
NGX_FIELD_AT_PTR_OF(ngx_http_headers_in_field, ngx_http_headers_in_t,
                    ngx_table_elt_t)


/*
 * An event of c found no live request: it was freed under the event (1.31.8
 * read it anyway, CVE-2026-137663), or c is closed. Nothing of the request
 * is read; an open connection is closed, as nothing can finish it.
 */
static void
ngx_http_conn_no_request(ngx_connection_t *c)
{
    if (c->fd == (ngx_socket_t) -1) {
        return;
    }

    NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                  "http event on a connection without a live request");

    ngx_http_close_connection(c);
}


/* the connection's header buffer, made by ngx_http_wait_request_handler
   before any handler below reads it */
static ngx_buf_t *
ngx_http_conn_buffer(const ngx_connection_t *c)
{
    if (c->buffer == NULL) {
        ngx_abort();
    }

    return c->buffer;
}


/* the buffer the request's header is read into: ngx_http_alloc_request sets
   it, so only a request made elsewhere (HTTP/2, not built) has none */
static ngx_buf_t *
ngx_http_header_in(const ngx_http_request_t *r)
{
    if (r->header_in == NULL) {
        ngx_abort();
    }

    return r->header_in;
}


/* r->header_in = b, a buffer of the connection's pool (c->buffer or a large
   header buffer), which outlives r; r is const in the ownership sense */
__unsafe static void
ngx_http_set_header_in(const ngx_http_request_t *r, ngx_buf_t *_Unchecked b)
{
    ((ngx_http_request_t *) r)->header_in = b;
}


/* the configuration of r, which outlives every request of the worker (a
   reload starts new workers) and is only read here */
__unsafe static ngx_http_core_srv_conf_t *_Static
ngx_http_srv_conf(const ngx_http_request_t *r)
{
    return ngx_safe_http_core_srv_conf((ngx_http_request_t *) r);
}


__unsafe static ngx_http_core_loc_conf_t *_Static
ngx_http_loc_conf(const ngx_http_request_t *r)
{
    return ngx_safe_http_core_loc_conf((ngx_http_request_t *) r);
}


__unsafe static ngx_http_core_main_conf_t *_Static
ngx_http_main_conf(const ngx_http_request_t *r)
{
    return ngx_safe_http_core_main_conf((ngx_http_request_t *) r);
}


static ngx_http_core_srv_conf_t *_Static
ngx_http_ctx_srv_conf(ngx_http_conf_ctx_t *_Static ctx)
{
    return ngx_safe_http_core_srv_conf_ctx(ctx);
}


/* a server's conf ctx and an address's conf, the configuration's */
__unsafe static ngx_http_conf_ctx_t *_Static
ngx_http_srv_conf_ctx(ngx_http_core_srv_conf_t *_Static cscf)
{
    return cscf->ctx;
}


__unsafe static ngx_http_addr_conf_t *_Static
ngx_http_addr_conf_static(const ngx_http_addr_conf_t *conf)
{
    return (ngx_http_addr_conf_t *) conf;
}


/* r->srv_conf and loc_conf from the server cscf (the configuration's) */
__unsafe static void
ngx_http_set_request_server(const ngx_http_request_t *r,
    ngx_http_core_srv_conf_t *_Static cscf)
{
    ((ngx_http_request_t *) r)->srv_conf = cscf->ctx->srv_conf;
    ((ngx_http_request_t *) r)->loc_conf = cscf->ctx->loc_conf;
}


/*
 * ngx_set_connection_log: c->log's file, writer and level from l, the
 * configuration's error_log. c is const in the ownership sense: the stores
 * are pointers of the configuration.
 */
__unsafe static void
ngx_http_set_connection_log(const ngx_connection_t *c,
    ngx_http_core_loc_conf_t *_Static clcf)
{
    ngx_log_t         *l;
    ngx_connection_t  *wc;

    wc = (ngx_connection_t *) c;
    l = clcf->error_log;

    ngx_set_connection_log(wc, l);
}


/* ngx_http_set_log_request: the request the connection's log names. c is
   const in the ownership sense: a store of a pointer the log only prints */
__unsafe static void
ngx_http_log_current_request(const ngx_connection_t *c,
    ngx_http_request_t *_Unchecked r)
{
    ((ngx_http_log_ctx_t *) c->log->data)->current_request = r;
}


/* the request a new request's log lines name */
__unsafe static void
ngx_http_log_set_request(const ngx_connection_t *c,
    ngx_http_request_t *_Unchecked r)
{
    ((ngx_http_log_ctx_t *) c->log->data)->request = r;
    ((ngx_http_log_ctx_t *) c->log->data)->current_request = r;
}


/*
 * ev->handler and r's event handlers, function pointer fields: set from a
 * function of this program passed by name. ev and r are const in the
 * ownership sense, as the store frees and allocates nothing.
 */
__unsafe static void
ngx_http_set_event_handler(const ngx_event_t *ev, void (*h)(ngx_event_t *ev))
{
    ((ngx_event_t *) ev)->handler = (ngx_event_handler_pt) h;
}


__unsafe static void
ngx_http_set_read_handler(const ngx_http_request_t *r,
    void (*h)(ngx_http_request_t *r))
{
    ((ngx_http_request_t *) r)->read_event_handler =
                                               (ngx_http_event_handler_pt) h;
}


__unsafe static void
ngx_http_set_write_handler_to(const ngx_http_request_t *r,
    void (*h)(ngx_http_request_t *r))
{
    ((ngx_http_request_t *) r)->write_event_handler =
                                               (ngx_http_event_handler_pt) h;
}


/* the cached time's seconds (ngx_time()); the event loop's thread updates it */
static time_t
ngx_http_time_now(void)
{
    return ngx_safe_timeofday().sec;
}


/*
 * size bytes of r's pool (the main request's, which a subrequest shares).
 * r is const: an allocation keeps every block of the pool. __unsafe for the
 * typed result.
 */
__unsafe static u_char *__sized_by_or_null(size)
ngx_http_pnalloc(const ngx_http_request_t *r, size_t size)
{
    return __unsafe_forge_bidi_indexable(u_char *, ngx_pnalloc(r->pool, size), size);
}


static u_char *__sized_by_or_null(size)
ngx_http_pool_pnalloc(ngx_pool_t *pool, size_t size)
{
    __unsafe {
        return __unsafe_forge_bidi_indexable(u_char *, ngx_pnalloc(pool, size), size);
    }
}


/* ---- the parser's positions ---- */


/*
 * The offset in b of p, a position the parser (ngx_http_parse_*) set into
 * the buffer it parsed. The positions are _Unchecked addresses; this is
 * where one is checked to lie in b->start..b->end, so bytes made from the
 * offset are b's.
 */
static size_t
ngx_http_buf_off(const ngx_buf_t *b, const u_char *_Unchecked _Nullable p)
{
    if (p == NULL || p < b->start || p > b->end) {
        ngx_abort();
    }

    __unsafe {
        return (size_t) (p - b->start);
    }
}


/*
 * The parser sets r->http_protocol.data and leaves its len 0: as a counted
 * pointer it has no byte to point at, so its offset in b is taken from its
 * address (checked to lie in b) rather than through a single pointer.
 */
static size_t
ngx_http_protocol_off(const ngx_buf_t *b, const ngx_http_request_t *r)
{
    uintptr_t  p;

    p = (uintptr_t) r->http_protocol.data;

    if (p < (uintptr_t) b->start || p > (uintptr_t) b->end) {
        ngx_abort();
    }

    return (size_t) (p - (uintptr_t) b->start);
}


/* s = the bytes of b from offset from up to offset to (b's buffer is a block
   of the connection's pool, which outlives the request s is in) */
static void
ngx_http_buf_str(ngx_str_t *_Unchecked s, const ngx_buf_t *b, size_t from,
    size_t to)
{
    if (to < from) {
        ngx_abort();
    }

    ngx_safe_str_set(s, b->start + from, to - from);
}


/* the free bytes of b, last..end, made from start so they are b's */
static u_char *__bidi_indexable
ngx_http_buf_free_space(ngx_buf_t *b)
{
    return b->start + (b->last - b->start);
}


/* p moved by new - old; p, old and new are addresses only */
#define ngx_http_moved(p, old, new)                                           \
    __unsafe_forge_single(u_char *, (uintptr_t) (new)                         \
                          + ((uintptr_t) (p) - (uintptr_t) (old)))


/*
 * The parser's positions moved with the bytes they point at, from old to new
 * (ngx_http_alloc_large_header_buffer copies the unparsed part of a line to
 * a larger buffer). They are addresses, moved by the same distance.
 */
__unsafe static void
ngx_http_move_parser_positions(ngx_http_request_t *r, ngx_uint_t request_line,
    u_char *_Unchecked _Nullable old, u_char *_Unchecked new)
{
    if (request_line) {
        r->request_start = new;

        if (r->request_end) {
            r->request_end = ngx_http_moved(r->request_end, old, new);
        }

        if (r->method_end) {
            r->method_end = ngx_http_moved(r->method_end, old, new);
        }

        if (r->uri_start) {
            r->uri_start = ngx_http_moved(r->uri_start, old, new);
        }

        if (r->uri_end) {
            r->uri_end = ngx_http_moved(r->uri_end, old, new);
        }

        if (r->schema_start) {
            r->schema_start = ngx_http_moved(r->schema_start, old, new);
            if (r->schema_end) {
                r->schema_end = ngx_http_moved(r->schema_end, old, new);
            }
        }

        if (r->host_start) {
            r->host_start = ngx_http_moved(r->host_start, old, new);
            if (r->host_end) {
                r->host_end = ngx_http_moved(r->host_end, old, new);
            }
        }

        if (r->uri_ext) {
            r->uri_ext = ngx_http_moved(r->uri_ext, old, new);
        }

        if (r->args_start) {
            r->args_start = ngx_http_moved(r->args_start, old, new);
        }

        if (r->http_protocol.data) {
            ngx_safe_str_set(&r->http_protocol,
                             __unsafe_forge_bidi_indexable(u_char *,
                                 ngx_http_moved(r->http_protocol.data, old, new),
                                 r->http_protocol.len),
                             r->http_protocol.len);
        }

    } else {
        r->header_name_start = new;

        if (r->header_name_end) {
            r->header_name_end = ngx_http_moved(r->header_name_end, old, new);
        }

        if (r->header_start) {
            r->header_start = ngx_http_moved(r->header_start, old, new);
        }

        if (r->header_end) {
            r->header_end = ngx_http_moved(r->header_end, old, new);
        }
    }
}


/*
 * The offset of needle (m bytes) in the n bytes of s from offset from, or -1.
 * nginx's ngx_strstrn and ngx_strcasestrn scan a header value up to its NUL;
 * a value holds no NUL (the parser refuses one), so its len bytes are the
 * same text. caseless compares s lowercased, needle being lowercase.
 */
static ssize_t
ngx_http_find_bytes(const u_char *__counted_by(n) s, size_t n, size_t from,
    const char *__counted_by(m) needle, size_t m, ngx_uint_t caseless)
{
    size_t  i, j;
    u_char  ch;

    if (m == 0 || from > n || n - from < m) {
        return -1;
    }

    for (i = from; i <= n - m; i++) {
        for (j = 0; j < m; j++) {
            ch = s[i + j];

            if (caseless) {
                ch = ngx_tolower(ch);
            }

            if (ch != (u_char) needle[j]) {
                break;
            }
        }

        if (j == m) {
            return (ssize_t) i;
        }
    }

    return -1;
}


/* ---- request headers ---- */


/* cmcf->headers_in_hash holds entries of ngx_http_headers_in
   (ngx_http_init_headers_in_hash) */
__unsafe static ngx_http_header_t *_Static _Nullable
ngx_http_headers_in_find(ngx_http_core_main_conf_t *_Static cmcf,
    ngx_uint_t key, u_char *__counted_by(len) name, size_t len)
{
    return ngx_hash_find(&cmcf->headers_in_hash, key, name, len);
}


/* the entry's handler, a function of this file (ngx_http_headers_in) */
__unsafe static ngx_int_t
ngx_http_header_call(ngx_http_header_t *_Static hh, ngx_http_request_t *r,
    ngx_table_elt_t *_Unchecked h)
{
    return hh->handler(r, h, hh->offset);
}


/*
 * Appends h to the headers of its name, at offset in r->headers_in (an
 * offsetof of the table above, checked by ngx_http_headers_in_field); h and
 * the headers already there are blocks of the request's pool.
 */
__unsafe static void
ngx_http_headers_in_append(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    ngx_table_elt_t  *last;

    h->next = NULL;

    last = ngx_http_headers_in_field(&r->headers_in, offset);

    if (last == NULL) {
        ngx_http_headers_in_field_set(&r->headers_in, offset, h);
        return;
    }

    while (last->next) {
        last = last->next;
    }

    last->next = h;
}


/* ---- trusted pool and chain work ---- */


/*
 * A new request of c, the first block of a pool of its own, with the
 * pointers nginx's request starts with: its pool, connection, http
 * connection, confs, header buffer, module ctx array and variables (sized by
 * globals of the configuration), header lists, and main (itself). The pool's
 * owner is the request itself, which no type can say: the count of the main
 * request decides when ngx_http_free_request destroys it. The result is a
 * borrow of c, the request's connection.
 */
__unsafe static ngx_http_request_t *_Nullable
ngx_http_request_make(const ngx_connection_t *c)
{
    ngx_pool_t                 *pool;
    ngx_http_request_t         *r;
    ngx_http_connection_t      *hc;
    ngx_http_core_srv_conf_t   *cscf;
    ngx_http_core_main_conf_t  *cmcf;

    hc = __unsafe_forge_single(ngx_http_connection_t *, c->data);

    cscf = ngx_safe_http_core_srv_conf_ctx(hc->conf_ctx);

    pool = ngx_create_pool(cscf->request_pool_size, c->log);
    if (pool == NULL) {
        return NULL;
    }

    r = ngx_pcalloc(pool, sizeof(ngx_http_request_t));
    if (r == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    r->pool = pool;

    r->http_connection = hc;
    r->signature = NGX_HTTP_MODULE;
    r->connection = (ngx_connection_t *) c;

    r->main_conf = hc->conf_ctx->main_conf;
    r->srv_conf = hc->conf_ctx->srv_conf;
    r->loc_conf = hc->conf_ctx->loc_conf;

    r->read_event_handler = ngx_http_block_reading;

    r->header_in = hc->busy ? hc->busy->buf : c->buffer;

    if (ngx_list_init(&r->headers_out.headers, r->pool, 20,
                      sizeof(ngx_table_elt_t))
        != NGX_OK)
    {
        ngx_destroy_pool(r->pool);
        return NULL;
    }

    if (ngx_list_init(&r->headers_out.trailers, r->pool, 4,
                      sizeof(ngx_table_elt_t))
        != NGX_OK)
    {
        ngx_destroy_pool(r->pool);
        return NULL;
    }

    r->ctx = ngx_pcalloc(r->pool, sizeof(void *) * ngx_http_max_module);
    if (r->ctx == NULL) {
        ngx_destroy_pool(r->pool);
        return NULL;
    }

    cmcf = ngx_safe_http_core_main_conf(r);

    /* a server with no indexed variables gets a 0-byte block; nginx reads
       it only below cmcf->variables.nelts */
    r->variables = __unsafe_forge_single(ngx_http_variable_value_t *,
                       ngx_pcalloc(r->pool, cmcf->variables.nelts
                                   * sizeof(ngx_http_variable_value_t)));
    if (r->variables == NULL) {
        ngx_destroy_pool(r->pool);
        return NULL;
    }

    r->main = r;

    r->log_handler = ngx_http_log_error_handler;

    return r;
}


/*
 * Frees the request: r is the first block of its pool. r->pool = NULL is
 * nginx's guard against a second close (ngx_http_free_request tests it).
 */
__unsafe static void
ngx_http_request_pool_free(ngx_http_request_t *r)
{
    ngx_pool_t  *pool;

    pool = r->pool;
    r->pool = NULL;

    ngx_destroy_pool(pool);
}


/* the request's pool, null once ngx_http_request_pool_free freed it */
static ngx_uint_t
ngx_http_request_freed(const ngx_http_request_t *r)
{
    return r->pool == NULL;
}


/* the main request's own posted request, kept in its ephemeral memory (the
   parser's positions, not used once the request line is parsed). nginx's
   ngx_http_ephemeral() is the address of r->uri_start, one pointer field:
   as a checked pointer it would be bounded by that field and trap on the
   larger struct, so the struct over those fields is forged with its size */
__unsafe static ngx_http_posted_request_t *
ngx_http_terminal_posted_request(ngx_http_request_t *mr)
{
    ngx_http_ephemeral_t  *e;

    e = __unsafe_forge_single(ngx_http_ephemeral_t *, ngx_http_ephemeral(mr));

    return &e->terminal_posted_request;
}


/* a posted request link in r's pool */
__unsafe static ngx_http_posted_request_t *_Nullable
ngx_http_posted_request_alloc(const ngx_http_request_t *r)
{
    return ngx_palloc(r->pool, sizeof(ngx_http_posted_request_t));
}


/*
 * Links pr, for r, after last (or first) on r's main request's posted list.
 * pr is a block of the main request's pool (ngx_http_posted_request_alloc)
 * or memory of the main request itself (its terminal posted request), so it
 * lives as long as the list; no pool type says that of a parameter.
 */
__unsafe static void
ngx_http_posted_request_link(ngx_http_request_t *_Unchecked r,
    ngx_http_posted_request_t *_Unchecked _Nullable last,
    ngx_http_posted_request_t *_Unchecked pr)
{
    pr->request = r;
    pr->next = NULL;

    if (last) {
        last->next = pr;

    } else {
        r->main->posted_requests = pr;
    }
}


/* the first posted request of mr is taken off its list (links of mr's
   pool); mr is const in the ownership sense: the unlink frees nothing */
__unsafe static void
ngx_http_posted_request_next(const ngx_http_request_t *mr,
    ngx_http_posted_request_t *_Unchecked pr)
{
    ((ngx_http_request_t *) mr)->posted_requests = pr->next;
}


/* the output filters on a chain link of r's pool, which they do not keep */
static ngx_int_t
ngx_http_output_chain(ngx_http_request_t *r, ngx_chain_t *_Unchecked out)
{
    __unsafe {
        return ngx_http_output_filter(r, out);
    }
}


/* the parsers read r->header_in and set r's positions into it */
__unsafe static ngx_int_t
ngx_http_parse_request_line_in(ngx_http_request_t *r)
{
    return ngx_http_parse_request_line(r, r->header_in);
}


__unsafe static ngx_int_t
ngx_http_parse_header_line_in(ngx_http_request_t *r,
    ngx_uint_t allow_underscores)
{
    return ngx_http_parse_header_line(r, r->header_in, allow_underscores);
}


/* ngx_free_chain: the link goes back on the pool's free list */
__unsafe static void
ngx_http_free_chain_link(const ngx_http_request_t *r,
    ngx_chain_t *_Unchecked cl)
{
    ngx_free_chain(r->pool, cl);
}


/* a cleanup's handler, a function pointer of the module that added it */
__unsafe static void
ngx_http_cleanup_call(const ngx_http_cleanup_t *cln)
{
    if (cln->handler) {
        cln->handler(cln->data);
    }
}


/* the subrequest's post handler, set by the module that made it */
__unsafe static ngx_int_t
ngx_http_post_subrequest_call(ngx_http_request_t *r, ngx_int_t rc)
{
    return r->post_subrequest->handler(r, r->post_subrequest->data, rc);
}


/* the log phase's handlers, an array of ngx_http_handler_pt */
__unsafe static void
ngx_http_log_phase_call(ngx_http_core_main_conf_t *_Static cmcf, ngx_uint_t i,
    ngx_http_request_t *r)
{
    ngx_http_handler_pt  *h;

    if (i >= cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.nelts) {
        ngx_abort();
    }

    h = __unsafe_forge_bidi_indexable(ngx_http_handler_pt *,
            cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.elts,
            cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.nelts
            * sizeof(ngx_http_handler_pt));

    h[i](r);
}


/* an http listening's servers is its port (ngx_http_add_addrs) */
__unsafe static ngx_http_port_t *
ngx_http_listening_port(const ngx_listening_t *ls)
{
    return ls->servers;
}


/* port->addrs is naddrs of ngx_http_in_addr_t, or on an IPv6 port of
   ngx_http_in6_addr_t (ngx_http_add_addrs, ngx_http_add_addrs6) */
__unsafe static ngx_http_in_addr_t *__bidi_indexable
ngx_http_port_addrs(const ngx_http_port_t *port)
{
    return __unsafe_forge_bidi_indexable(ngx_http_in_addr_t *, port->addrs,
                               port->naddrs * sizeof(ngx_http_in_addr_t));
}


#if (NGX_HAVE_INET6)

__unsafe static ngx_http_in6_addr_t *__bidi_indexable
ngx_http_port_addrs6(const ngx_http_port_t *port)
{
    return __unsafe_forge_bidi_indexable(ngx_http_in6_addr_t *, port->addrs,
                               port->naddrs * sizeof(ngx_http_in6_addr_t));
}


__unsafe static ngx_uint_t
ngx_http_in6_addr_eq(const struct in6_addr *a, const struct in6_addr *b)
{
    return ngx_memcmp(a, b, 16) == 0;
}

#endif


/* the http connection and the log ctx, blocks of c's pool; they hold
   pointers no pool type allows (configuration, chains, the connection) */
__unsafe static ngx_http_connection_t *_Nullable
ngx_http_connection_alloc(const ngx_connection_t *c)
{
    return ngx_pcalloc(c->pool, sizeof(ngx_http_connection_t));
}


__unsafe static ngx_http_log_ctx_t *_Nullable
ngx_http_log_ctx_alloc(const ngx_connection_t *c)
{
    return ngx_palloc(c->pool, sizeof(ngx_http_log_ctx_t));
}


/* a temporary buffer of size bytes of c's pool, the connection's buffer */
__unsafe static ngx_buf_t *_Nullable
ngx_http_conn_create_buffer(const ngx_connection_t *c, size_t size)
{
    ngx_buf_t  *b;

    b = ngx_create_temp_buf(c->pool, size);
    if (b == NULL) {
        return NULL;
    }

    ((ngx_connection_t *) c)->buffer = b;

    return b;
}


/* size bytes of c's pool for b; pos and last at start */
__unsafe static ngx_int_t
ngx_http_buf_alloc(const ngx_connection_t *c, ngx_buf_t *b, size_t size)
{
    u_char  *p;

    p = ngx_palloc(c->pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    b->start = p;
    b->end = p + size;
    b->pos = p;
    b->last = p;

    return NGX_OK;
}


/*
 * Gives b's memory back to c's pool if it is a large allocation, as nginx
 * does to keep an idle connection small. nginx keeps the freed start and end
 * (or pos and last) and marks the buffer by one null pointer; here all four
 * are null, and the handlers that read again allocate
 * client_header_buffer_size bytes, the size the buffer was made with.
 */
__unsafe static void
ngx_http_buf_release(const ngx_connection_t *c, ngx_buf_t *b)
{
    if (ngx_pfree(c->pool, b->start) == NGX_OK) {
        b->pos = NULL;
        b->last = NULL;
        b->start = NULL;
        b->end = NULL;
        return;
    }

    b->pos = b->start;
    b->last = b->start;
}


/*
 * A large header buffer for r: one from the http connection's free list, or
 * a new one of c's pool while fewer than num are busy; it is put on the busy
 * list. *rc is NGX_DECLINED when none can be had, NGX_ERROR on no memory.
 * hc's chains and buffers are blocks of the connection's pool (hc is reached
 * through r, so no type says which pool).
 */
__unsafe static ngx_buf_t *_Nullable
ngx_http_large_header_buffer(const ngx_http_request_t *r,
    ngx_http_core_srv_conf_t *_Static cscf, ngx_int_t *rc)
{
    ngx_buf_t              *b;
    ngx_chain_t            *cl;
    ngx_http_connection_t  *hc;

    hc = r->http_connection;

    if (hc->free) {
        cl = hc->free;
        hc->free = cl->next;

        b = cl->buf;

    } else if (hc->nbusy < cscf->large_client_header_buffers.num) {

        b = ngx_create_temp_buf(r->connection->pool,
                                cscf->large_client_header_buffers.size);
        if (b == NULL) {
            *rc = NGX_ERROR;
            return NULL;
        }

        cl = ngx_alloc_chain_link(r->connection->pool);
        if (cl == NULL) {
            *rc = NGX_ERROR;
            return NULL;
        }

        cl->buf = b;

    } else {
        *rc = NGX_DECLINED;
        return NULL;
    }

    cl->next = hc->busy;
    hc->busy = cl;
    hc->nbusy++;

    *rc = NGX_OK;

    return b;
}


/*
 * Keepalive with a pipelined request in a large header buffer: the other
 * large buffers go to the free list, and only the one holding the next
 * request stays busy (ngx_http_alloc_request reads it from there).
 */
__unsafe static ngx_int_t
ngx_http_keep_pipelined_buffer(const ngx_http_request_t *r)
{
    ngx_buf_t              *b, *f;
    ngx_chain_t            *cl, *ln;
    ngx_connection_t       *c;
    ngx_http_connection_t  *hc;

    c = r->connection;
    hc = r->http_connection;
    b = r->header_in;

    for (cl = hc->busy; cl; /* void */) {
        ln = cl;
        cl = cl->next;

        if (ln->buf == b) {
            ngx_free_chain(c->pool, ln);
            continue;
        }

        f = ln->buf;
        f->pos = f->start;
        f->last = f->start;

        ln->next = hc->free;
        hc->free = ln;
    }

    cl = ngx_alloc_chain_link(c->pool);
    if (cl == NULL) {
        return NGX_ERROR;
    }

    cl->buf = b;
    cl->next = NULL;

    hc->busy = cl;
    hc->nbusy = 1;

    return NGX_OK;
}


/* an idle keepalive connection gives back its large header buffers */
__unsafe static void
ngx_http_free_large_buffers(const ngx_connection_t *c,
    ngx_http_connection_t *_Unchecked hc)
{
    ngx_chain_t  *cl, *ln;

    if (hc->free) {
        for (cl = hc->free; cl; /* void */) {
            ln = cl;
            cl = cl->next;
            ngx_pfree(c->pool, ln->buf->start);
            ngx_free_chain(c->pool, ln);
        }

        hc->free = NULL;
    }

    if (hc->busy) {
        for (cl = hc->busy; cl; /* void */) {
            ln = cl;
            cl = cl->next;
            ngx_pfree(c->pool, ln->buf->start);
            ngx_free_chain(c->pool, ln);
        }

        hc->busy = NULL;
        hc->nbusy = 0;
    }
}


/* reads the PROXY protocol header at the start of c's buffer; the offset of
   the byte after it, or -1 on an error */
__unsafe static ssize_t
ngx_http_proxy_protocol_read(ngx_connection_t *c)
{
    u_char     *p;
    ngx_buf_t  *b;

    b = c->buffer;

    p = ngx_proxy_protocol_read(c, b->pos, b->last);

    if (p == NULL) {
        return -1;
    }

    return p - c->buffer->start;
}


/* a server conf from the virtual names hash, the configuration's */
__unsafe static ngx_http_core_srv_conf_t *_Static _Nullable
ngx_http_virtual_names_find(ngx_http_virtual_names_t *_Static virtual_names,
    ngx_str_t *host)
{
    return ngx_hash_find_combined(&virtual_names->names,
                                  ngx_hash_key(host->data, host->len),
                                  host->data, host->len);
}


/* ngx_tcp_nodelay_and_tcp_nopush, set once when the worker starts */
static ngx_uint_t
ngx_http_tcp_nodelay_and_tcp_nopush(void)
{
    __unsafe {
        return ngx_tcp_nodelay_and_tcp_nopush;
    }
}


/* SO_LINGER off with a zero timeout: a timed out connection is reset */
__unsafe static void
ngx_http_reset_on_close(const ngx_connection_t *c, const ngx_log_t *log)
{
    struct linger  linger;

    linger.l_onoff = 1;
    linger.l_linger = 0;

    if (setsockopt(c->fd, SOL_SOCKET, SO_LINGER,
                   (const void *) &linger, sizeof(struct linger)) == -1)
    {
        NGX_SAFE_LOG(NGX_LOG_ALERT, log, ngx_socket_errno,
                      "setsockopt(SO_LINGER) failed");
    }
}


/* the early read predicates of the server, the configuration's */
__unsafe static ngx_int_t
ngx_http_test_early_read(ngx_http_request_t *r,
    ngx_http_core_srv_conf_t *_Static cscf)
{
    return ngx_http_test_predicates(r, cscf->client_body_early_read);
}


/* nginx's request handlers, called from a function of this file so that
   one of this program is stored */
static void
ngx_http_run_phases_handler(ngx_http_request_t *r)
{
    ngx_http_core_run_phases(r);
}


static void
ngx_http_discarded_body_handler(ngx_http_request_t *r)
{
    ngx_http_discarded_request_body_handler(r);
}


/* reads the body, then runs the phases: ngx_http_handler, declared with a
   checked parameter, cast to the body handler type it is */
__unsafe static ngx_int_t
ngx_http_read_early_body_then_run(ngx_http_request_t *r)
{
    return ngx_http_read_client_request_body(r,
                       (ngx_http_client_body_handler_pt) ngx_http_handler);
}


/* the log ctx's back pointers, followed only by the log handlers */
static ngx_connection_t *
ngx_http_log_ctx_connection(const ngx_http_log_ctx_t *ctx)
{
    __unsafe {
        return ctx->connection;
    }
}


/* ---- the request lifetime ---- */


void
ngx_http_init_connection(ngx_connection_t *c)
{
    ngx_uint_t                 i;
    ngx_event_t               *rev;
    struct sockaddr_in        *sin;
    ngx_http_port_t           *port;
    ngx_http_in_addr_t        *__bidi_indexable addr;
    ngx_http_log_ctx_t        *ctx;
    ngx_http_connection_t     *hc;
    ngx_http_core_srv_conf_t  *_Static cscf;
#if (NGX_HAVE_INET6)
    struct sockaddr_in6       *sin6;
    ngx_http_in6_addr_t       *__bidi_indexable addr6;
#endif

    hc = ngx_http_connection_alloc(c);
    if (hc == NULL) {
        ngx_http_close_connection(c);
        return;
    }

    ngx_http_conn_set_hc(c, hc);

    /* find the server configuration for the address:port */

    port = ngx_http_listening_port(c->listening);

    if (port->naddrs > 1) {

        /*
         * there are several addresses on this port and one of them
         * is an "*:port" wildcard so getsockname() in ngx_http_server_addr()
         * is required to determine a server address
         */

        if (ngx_connection_local_sockaddr(c, NULL, 0) != NGX_OK) {
            ngx_http_close_connection(c);
            return;
        }

        hc = ngx_http_conn_hc(c);
        port = ngx_http_listening_port(c->listening);

        switch (ngx_safe_connection_local_sockaddr(c)->sa_family) {

#if (NGX_HAVE_INET6)
        case AF_INET6:
            sin6 = ngx_safe_sockaddr_in6(
                                       ngx_safe_connection_local_sockaddr(c));

            addr6 = ngx_http_port_addrs6(port);

            /* the last address is "*" */

            for (i = 0; i < port->naddrs - 1; i++) {
                if (ngx_http_in6_addr_eq(&addr6[i].addr6, &sin6->sin6_addr)) {
                    break;
                }
            }

            hc->addr_conf = ngx_http_addr_conf_static(&addr6[i].conf);

            break;
#endif

        default: /* AF_INET */
            sin = ngx_safe_sockaddr_in(ngx_safe_connection_local_sockaddr(c));

            addr = ngx_http_port_addrs(port);

            /* the last address is "*" */

            for (i = 0; i < port->naddrs - 1; i++) {
                if (addr[i].addr == sin->sin_addr.s_addr) {
                    break;
                }
            }

            hc->addr_conf = ngx_http_addr_conf_static(&addr[i].conf);

            break;
        }

    } else {

        switch (ngx_safe_connection_local_sockaddr(c)->sa_family) {

#if (NGX_HAVE_INET6)
        case AF_INET6:
            addr6 = ngx_http_port_addrs6(port);
            hc->addr_conf = ngx_http_addr_conf_static(&addr6[0].conf);
            break;
#endif

        default: /* AF_INET */
            addr = ngx_http_port_addrs(port);
            hc->addr_conf = ngx_http_addr_conf_static(&addr[0].conf);
            break;
        }
    }

    /* the default server configuration for the address:port */
    hc->conf_ctx = ngx_http_srv_conf_ctx(hc->addr_conf->default_server);

    ctx = ngx_http_log_ctx_alloc(c);
    if (ctx == NULL) {
        ngx_http_close_connection(c);
        return;
    }

    ctx->connection = c;
    ctx->request = NULL;
    ctx->current_request = NULL;

    c->log->connection = c->number;
    ngx_http_log_ctx_set(c->log, ctx);
    ngx_safe_log_set_handler(c->log, ngx_http_log_error);
    ngx_safe_log_set_action(c->log, "waiting for request");

    c->log_error = NGX_ERROR_INFO;

    hc = ngx_http_conn_hc(c);

    rev = c->read;
    ngx_http_set_event_handler(rev, ngx_http_wait_request_handler);
    ngx_http_set_event_handler(c->write, ngx_http_empty_handler);

#if (NGX_HTTP_V3)
    if (hc->addr_conf->quic) {
        ngx_http_v3_init_stream(c);
        return;
    }
#endif

#if (NGX_HTTP_SSL)
    if (hc->addr_conf->ssl) {
        hc->ssl = 1;
        c->log->action = "SSL handshaking";
        rev->handler = ngx_http_ssl_handshake;
    }
#endif

    if (hc->addr_conf->proxy_protocol) {
        hc->proxy_protocol = 1;
        ngx_safe_log_set_action(c->log, "reading PROXY protocol");
    }

    if (rev->ready) {
        /* the deferred accept() */

        if (ngx_safe_use_accept_mutex()) {
            ngx_safe_post_event(rev);
            return;
        }

        ngx_safe_event_call(rev);
        return;
    }

    cscf = ngx_http_ctx_srv_conf(hc->conf_ctx);

    ngx_safe_add_timer(rev, cscf->client_header_timeout);

    c = ngx_safe_event_connection(rev);

    ngx_reusable_connection(c, 1);

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        ngx_http_close_connection(c);
        return;
    }
}


static void
ngx_http_wait_request_handler(ngx_event_t *rev)
{
    size_t                     size;
    ssize_t                    n, off;
    ngx_buf_t                 *b;
    ngx_connection_t          *c;
    ngx_http_request_t        *r;
    ngx_http_connection_t     *hc;
#if (NGX_HTTP_V2)
    ngx_http_v2_srv_conf_t    *h2scf;
#endif
    ngx_http_core_srv_conf_t  *_Static cscf;

    c = ngx_safe_event_connection(rev);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http wait request handler");

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
        ngx_http_close_connection(c);
        return;
    }

    if (c->close) {
        ngx_http_close_connection(c);
        return;
    }

    hc = ngx_http_conn_hc(c);
    cscf = ngx_http_ctx_srv_conf(hc->conf_ctx);

    size = cscf->client_header_buffer_size;

    b = c->buffer;

    if (b == NULL) {
        b = ngx_http_conn_create_buffer(c, size);
        if (b == NULL) {
            ngx_http_close_connection(c);
            return;
        }

    } else if (b->start == NULL) {

        if (ngx_http_buf_alloc(c, b, size) != NGX_OK) {
            ngx_http_close_connection(c);
            return;
        }
    }

    n = ngx_safe_connection_recv(c, ngx_http_buf_free_space(b),
                                 b->end - b->last);

    if (n == NGX_AGAIN) {

        if (!rev->timer_set) {
            ngx_safe_add_timer(rev, cscf->client_header_timeout);
            c = ngx_safe_event_connection(rev);
            ngx_reusable_connection(c, 1);
        }

        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_http_close_connection(ngx_safe_event_connection(rev));
            return;
        }

        c = ngx_safe_event_connection(rev);

        b = ngx_http_conn_buffer(c);

        if (b->pos == b->last) {

            /*
             * We are trying to not hold c->buffer's memory for an
             * idle connection.
             */

            ngx_http_buf_release(c, b);
        }

        return;
    }

    if (n == NGX_ERROR) {
        ngx_http_close_connection(c);
        return;
    }

    if (n == 0) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                      "client closed connection");
        ngx_http_close_connection(c);
        return;
    }

    ngx_safe_buf_set_data(b, b->pos - b->start, b->last - b->start + n);

    if (hc->proxy_protocol) {
        hc->proxy_protocol = 0;

        off = ngx_http_proxy_protocol_read(c);

        if (off < 0) {
            ngx_http_close_connection(c);
            return;
        }

        b = ngx_http_conn_buffer(c);

        ngx_safe_buf_set_data(b, off, b->last - b->start);

        if (b->pos == b->last) {
            ngx_safe_log_set_action(c->log, "waiting for request");
            ngx_safe_buf_set_data(b, 0, 0);
            ngx_safe_post_event(rev);
            return;
        }
    }

#if (NGX_HTTP_V2)

    h2scf = ngx_http_get_module_srv_conf(hc->conf_ctx, ngx_http_v2_module);

    if (!hc->ssl && (h2scf->enable || hc->addr_conf->http2)) {

        size = ngx_min(sizeof(NGX_HTTP_V2_PREFACE) - 1,
                       (size_t) (b->last - b->pos));

        if (ngx_memcmp(b->pos, NGX_HTTP_V2_PREFACE, size) == 0) {

            if (size == sizeof(NGX_HTTP_V2_PREFACE) - 1) {
                ngx_http_v2_init(rev);
                return;
            }

            ngx_post_event(rev, &ngx_posted_events);
            return;
        }
    }

#endif

    ngx_safe_log_set_action(c->log, "reading client request line");

    ngx_reusable_connection(c, 0);

    r = ngx_http_create_request(c);
    if (r == NULL) {
        ngx_http_close_connection(c);
        return;
    }

    ngx_http_conn_set_request(c, r);

    ngx_http_set_event_handler(rev, ngx_http_process_request_line);
    ngx_http_process_request_line(rev);
}


ngx_http_request_t *
ngx_http_create_request(ngx_connection_t *c)
{
    ngx_http_request_t        *r;
    ngx_http_core_loc_conf_t  *_Static clcf;

    r = ngx_http_alloc_request(c);
    if (r == NULL) {
        return NULL;
    }

    c->requests++;

    clcf = ngx_http_loc_conf(r);

    ngx_http_set_connection_log(c, clcf);

    ngx_http_log_set_request(c, r);

#if (NGX_STAT_STUB)
    (void) ngx_atomic_fetch_add(ngx_stat_reading, 1);
    r->stat_reading = 1;
    (void) ngx_atomic_fetch_add(ngx_stat_requests, 1);
#endif

    return r;
}


static ngx_http_request_t *_Nullable
ngx_http_alloc_request(ngx_connection_t *c)
{
    ngx_time_t           tp;
    ngx_http_request_t  *r;

    /* c->data is the http connection here: the request is made from it */
    (void) ngx_http_conn_hc(c);

    r = ngx_http_request_make(c);
    if (r == NULL) {
        return NULL;
    }

#if (NGX_HTTP_SSL)
    if (c->ssl && !c->ssl->sendfile) {
        r->main_filter_need_in_memory = 1;
    }
#endif

    r->count = 1;

    tp = ngx_safe_timeofday();
    r->start_sec = tp.sec;
    r->start_msec = tp.msec;

    r->method = NGX_HTTP_UNKNOWN;
    r->http_version = NGX_HTTP_VERSION_10;

    r->headers_in.content_length_n = -1;
    r->headers_in.keep_alive_n = -1;
    r->headers_out.content_length_n = -1;
    r->headers_out.last_modified_time = -1;

    r->uri_changes = NGX_HTTP_MAX_URI_CHANGES + 1;
    r->subrequests = NGX_HTTP_MAX_SUBREQUESTS + 1;

    r->http_state = NGX_HTTP_READING_REQUEST_STATE;

    return r;
}


#if (NGX_HTTP_SSL)

static void
ngx_http_ssl_handshake(ngx_event_t *rev)
{
    u_char                    *p, buf[NGX_PROXY_PROTOCOL_MAX_HEADER + 1];
    size_t                     size;
    ssize_t                    n;
    ngx_err_t                  err;
    ngx_int_t                  rc;
    ngx_connection_t          *c;
    ngx_http_connection_t     *hc;
    ngx_http_ssl_srv_conf_t   *sscf;
    ngx_http_core_loc_conf_t  *clcf;
    ngx_http_core_srv_conf_t  *cscf;

    c = rev->data;
    hc = c->data;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, rev->log, 0,
                   "http check ssl handshake");

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
        ngx_http_close_connection(c);
        return;
    }

    if (c->close) {
        ngx_http_close_connection(c);
        return;
    }

    size = hc->proxy_protocol ? sizeof(buf) : 1;

    n = recv(c->fd, (char *) buf, size, MSG_PEEK);

    err = ngx_socket_errno;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, rev->log, 0, "http recv(): %z", n);

    if (n == -1) {
        if (err == NGX_EAGAIN) {
            rev->ready = 0;

            if (!rev->timer_set) {
                cscf = ngx_http_get_module_srv_conf(hc->conf_ctx,
                                                    ngx_http_core_module);
                ngx_add_timer(rev, cscf->client_header_timeout);
                ngx_reusable_connection(c, 1);
            }

            if (ngx_handle_read_event(rev, 0) != NGX_OK) {
                ngx_http_close_connection(c);
            }

            return;
        }

        ngx_connection_error(c, err, "recv() failed");
        ngx_http_close_connection(c);

        return;
    }

    if (hc->proxy_protocol) {
        hc->proxy_protocol = 0;

        p = ngx_proxy_protocol_read(c, buf, buf + n);

        if (p == NULL) {
            ngx_http_close_connection(c);
            return;
        }

        size = p - buf;

        if (c->recv(c, buf, size) != (ssize_t) size) {
            ngx_http_close_connection(c);
            return;
        }

        c->log->action = "SSL handshaking";

        if (n == (ssize_t) size) {
            ngx_post_event(rev, &ngx_posted_events);
            return;
        }

        n = 1;
        buf[0] = *p;
    }

    if (n == 1) {
        if (buf[0] & 0x80 /* SSLv2 */ || buf[0] == 0x16 /* SSLv3/TLSv1 */) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, rev->log, 0,
                           "https ssl handshake: 0x%02Xd", buf[0]);

            clcf = ngx_http_get_module_loc_conf(hc->conf_ctx,
                                                ngx_http_core_module);

            if (clcf->tcp_nodelay && ngx_tcp_nodelay(c) != NGX_OK) {
                ngx_http_close_connection(c);
                return;
            }

            sscf = ngx_http_get_module_srv_conf(hc->conf_ctx,
                                                ngx_http_ssl_module);

            if (ngx_ssl_create_connection(&sscf->ssl, c, NGX_SSL_BUFFER)
                != NGX_OK)
            {
                ngx_http_close_connection(c);
                return;
            }

            ngx_reusable_connection(c, 0);

            rc = ngx_ssl_handshake(c);

            if (rc == NGX_AGAIN) {

                if (!rev->timer_set) {
                    cscf = ngx_http_get_module_srv_conf(hc->conf_ctx,
                                                        ngx_http_core_module);
                    ngx_add_timer(rev, cscf->client_header_timeout);
                }

                c->ssl->handler = ngx_http_ssl_handshake_handler;
                return;
            }

            ngx_http_ssl_handshake_handler(c);

            return;
        }

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, rev->log, 0, "plain http");

        c->log->action = "waiting for request";

        rev->handler = ngx_http_wait_request_handler;
        ngx_http_wait_request_handler(rev);

        return;
    }

    NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0, "client closed connection");
    ngx_http_close_connection(c);
}


static void
ngx_http_ssl_handshake_handler(ngx_connection_t *c)
{
    if (c->ssl->handshaked) {

        /*
         * The majority of browsers do not send the "close notify" alert.
         * Among them are MSIE, old Mozilla, Netscape 4, Konqueror,
         * and Links.  And what is more, MSIE ignores the server's alert.
         *
         * Opera and recent Mozilla send the alert.
         */

        c->ssl->no_wait_shutdown = 1;

#if (NGX_HTTP_V2                                                              \
     && defined TLSEXT_TYPE_application_layer_protocol_negotiation)
        {
        unsigned int             len;
        const unsigned char     *data;
        ngx_http_connection_t   *hc;
        ngx_http_v2_srv_conf_t  *h2scf;

        hc = c->data;

        h2scf = ngx_http_get_module_srv_conf(hc->conf_ctx, ngx_http_v2_module);

        if (h2scf->enable || hc->addr_conf->http2) {

            SSL_get0_alpn_selected(c->ssl->connection, &data, &len);

            if (len == 2 && data[0] == 'h' && data[1] == '2') {
                ngx_http_v2_init(c->read);
                return;
            }
        }
        }
#endif

        c->log->action = "waiting for request";

        c->read->handler = ngx_http_wait_request_handler;
        /* STUB: epoll edge */ c->write->handler = ngx_http_empty_handler;

        ngx_reusable_connection(c, 1);

        ngx_http_wait_request_handler(c->read);

        return;
    }

    if (c->read->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
    }

    ngx_http_close_connection(c);
}


#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME

int
ngx_http_ssl_servername(ngx_ssl_conn_t *ssl_conn, int *ad, void *arg)
{
    ngx_int_t                  rc;
    ngx_str_t                  host;
    const char                *servername;
    ngx_connection_t          *c;
    ngx_http_connection_t     *hc;
    ngx_http_ssl_srv_conf_t   *sscf;
    ngx_http_core_loc_conf_t  *clcf;
    ngx_http_core_srv_conf_t  *cscf;

    c = ngx_ssl_get_connection(ssl_conn);

    if (c->ssl->handshaked) {
        *ad = SSL_AD_NO_RENEGOTIATION;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    if (c->ssl->sni_accepted) {
        return SSL_TLSEXT_ERR_OK;
    }

    if (c->ssl->handshake_rejected) {
        *ad = SSL_AD_UNRECOGNIZED_NAME;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    hc = c->data;

    if (arg != NULL) {
        host = *(ngx_str_t *) arg;

        if (host.data == NULL) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "SSL server name: null");
            goto done;
        }

    } else {
        servername = SSL_get_servername(ssl_conn, TLSEXT_NAMETYPE_host_name);

        if (servername == NULL) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "SSL server name: null");
            goto done;
        }

        host.len = ngx_strlen(servername);
        host.data = (u_char *) servername;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "SSL server name: \"%V\"", &host);

    if (host.len == 0) {
        goto done;
    }

    rc = ngx_http_validate_host(&host, NULL, c->pool, 1);

    if (rc == NGX_ERROR) {
        goto error;
    }

    if (rc == NGX_DECLINED) {
        goto done;
    }

    cscf = ngx_http_find_virtual_server(c, hc->addr_conf->virtual_names,
                                        &host, NULL, &rc);

    if (rc == NGX_ERROR) {
        goto error;
    }

    if (rc == NGX_DECLINED) {
        goto done;
    }

    hc->ssl_servername = ngx_palloc(c->pool, sizeof(ngx_str_t));
    if (hc->ssl_servername == NULL) {
        goto error;
    }

    *hc->ssl_servername = host;

    hc->conf_ctx = cscf->ctx;

    clcf = ngx_http_get_module_loc_conf(hc->conf_ctx, ngx_http_core_module);

    ngx_set_connection_log(c, clcf->error_log);

    sscf = ngx_http_get_module_srv_conf(cscf->ctx, ngx_http_ssl_module);

    c->ssl->buffer_size = sscf->buffer_size;

    if (sscf->ssl.ctx) {
        if (SSL_set_SSL_CTX(ssl_conn, sscf->ssl.ctx) == NULL) {
            goto error;
        }

        /*
         * SSL_set_SSL_CTX() only changes certs as of 1.0.0d
         * adjust other things we care about
         */

        SSL_set_verify(ssl_conn, SSL_CTX_get_verify_mode(sscf->ssl.ctx),
                       SSL_CTX_get_verify_callback(sscf->ssl.ctx));

        SSL_set_verify_depth(ssl_conn, SSL_CTX_get_verify_depth(sscf->ssl.ctx));

#if OPENSSL_VERSION_NUMBER >= 0x009080dfL
        /* only in 0.9.8m+ */
        SSL_clear_options(ssl_conn, SSL_get_options(ssl_conn) &
                                    ~SSL_CTX_get_options(sscf->ssl.ctx));
#endif

        SSL_set_options(ssl_conn, SSL_CTX_get_options(sscf->ssl.ctx));

#ifdef SSL_OP_NO_RENEGOTIATION
        SSL_set_options(ssl_conn, SSL_OP_NO_RENEGOTIATION);
#endif

#ifdef SSL_OP_ENABLE_MIDDLEBOX_COMPAT
#if (NGX_HTTP_V3)
        if (c->listening->quic) {
            SSL_clear_options(ssl_conn, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);
        }
#endif
#endif
    }

done:

    sscf = ngx_http_get_module_srv_conf(hc->conf_ctx, ngx_http_ssl_module);

    if (sscf->reject_handshake) {
        c->ssl->handshake_rejected = 1;
        *ad = SSL_AD_UNRECOGNIZED_NAME;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    c->ssl->sni_accepted = 1;
    return SSL_TLSEXT_ERR_OK;

error:

    *ad = SSL_AD_INTERNAL_ERROR;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

#endif


#ifdef SSL_R_CERT_CB_ERROR

int
ngx_http_ssl_certificate(ngx_ssl_conn_t *ssl_conn, void *arg)
{
    ngx_str_t                  cert, key;
    ngx_uint_t                 i, nelts;
    ngx_connection_t          *c;
    ngx_http_request_t        *r;
    ngx_http_ssl_srv_conf_t   *sscf;
    ngx_http_complex_value_t  *certs, *keys;

    c = ngx_ssl_get_connection(ssl_conn);

    if (c->ssl->handshaked) {
        return 0;
    }

    r = ngx_http_alloc_request(c);
    if (r == NULL) {
        return 0;
    }

    r->logged = 1;

    sscf = arg;

    nelts = sscf->certificate_values->nelts;
    certs = sscf->certificate_values->elts;
    keys = sscf->certificate_key_values->elts;

    for (i = 0; i < nelts; i++) {

        if (ngx_http_complex_value(r, &certs[i], &cert) != NGX_OK) {
            goto failed;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "ssl cert: \"%s\"", cert.data);

        if (ngx_http_complex_value(r, &keys[i], &key) != NGX_OK) {
            goto failed;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "ssl key: \"%s\"", key.data);

        if (ngx_ssl_connection_certificate(c, r->pool, &cert, &key,
                                           sscf->certificate_cache,
                                           sscf->passwords)
            != NGX_OK)
        {
            goto failed;
        }
    }

    ngx_http_free_request(r, 0);
    c->log->action = "SSL handshaking";
    c->destroyed = 0;
    return 1;

failed:

    ngx_http_free_request(r, 0);
    c->log->action = "SSL handshaking";
    c->destroyed = 0;
    return 0;
}

#endif

#endif


static void
ngx_http_process_request_line(ngx_event_t *rev)
{
    size_t               s, e;
    ssize_t              n;
    ngx_int_t            rc, rv;
    ngx_str_t            host;
    in_port_t            port;
    ngx_buf_t           *b;
    ngx_connection_t    *c;
    ngx_http_request_t  *r;

    c = ngx_safe_event_connection(rev);
    r = ngx_http_conn_request(c);

    if (r == NULL) {
        ngx_http_conn_no_request(c);
        return;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, rev->log, 0,
                   "http process request line");

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
        c->timedout = 1;
        ngx_http_close_request(r, NGX_HTTP_REQUEST_TIME_OUT);
        return;
    }

    rc = NGX_AGAIN;

    for ( ;; ) {

        if (rc == NGX_AGAIN) {
            n = ngx_http_read_request_header(r);

            if (n == NGX_AGAIN || n == NGX_ERROR) {
                break;
            }
        }

        rc = ngx_http_parse_request_line_in(r);

        if (rc == NGX_OK) {

            /* the request line has been parsed successfully */

            b = ngx_http_header_in(r);

            s = ngx_http_buf_off(b, r->request_start);
            e = ngx_http_buf_off(b, r->request_end);

            ngx_http_buf_str(&r->request_line, b, s, e);
            r->request_length = (b->pos - b->start) - s;

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "http request line: \"%V\"", &r->request_line);

            ngx_http_buf_str(&r->method_name, b, s,
                             ngx_http_buf_off(b, r->method_end) + 1);

            if (r->http_protocol.data) {
                ngx_http_buf_str(&r->http_protocol, b,
                                 ngx_http_protocol_off(b, r), e);
            }

            if (ngx_http_process_request_uri(r) != NGX_OK) {
                break;
            }

            b = ngx_http_header_in(r);

            if (r->schema_end) {
                ngx_http_buf_str(&r->schema, b,
                                 ngx_http_buf_off(b, r->schema_start),
                                 ngx_http_buf_off(b, r->schema_end));
            }

            if (r->host_end) {

                ngx_http_buf_str(&host, b, ngx_http_buf_off(b, r->host_start),
                                 ngx_http_buf_off(b, r->host_end));

                rc = ngx_http_validate_host(&host, &port, r->pool, 0);

                if (rc == NGX_DECLINED) {
                    NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                                  "client sent invalid host in request line");
                    ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
                    break;
                }

                if (rc == NGX_ERROR) {
                    ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                    break;
                }

                if (ngx_http_set_virtual_server(r, &host) == NGX_ERROR) {
                    break;
                }

                /* host is in the header buffer or the request's pool */
                ngx_safe_str_set(&r->headers_in.server, host.data, host.len);
                r->port = port;
            }

            if (r->http_version < NGX_HTTP_VERSION_10) {

                host = r->headers_in.server;

                if (host.len == 0
                    && ngx_http_set_virtual_server(r, &host) == NGX_ERROR)
                {
                    break;
                }

                ngx_http_process_request(r);
                break;
            }


            if (ngx_http_header_list_init(&r->headers_in.headers, r->pool, 20)
                != NGX_OK)
            {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                break;
            }

            ngx_safe_log_set_action(c->log, "reading client request headers");

            ngx_http_set_event_handler(rev, ngx_http_process_request_headers);
            ngx_http_process_request_headers(rev);

            break;
        }

        if (rc != NGX_AGAIN) {

            /* there was error while a request line parsing */

            NGX_SAFE_LOG_TABLE(NGX_LOG_INFO, c->log, 0,
                          ngx_http_client_errors[rc - NGX_HTTP_CLIENT_ERROR]);

            if (rc == NGX_HTTP_PARSE_INVALID_VERSION) {
                ngx_http_finalize_request(r, NGX_HTTP_VERSION_NOT_SUPPORTED);

            } else {
                ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            }

            break;
        }

        /* NGX_AGAIN: a request line parsing is still incomplete */

        b = ngx_http_header_in(r);

        if (b->pos == b->end) {

            rv = ngx_http_alloc_large_header_buffer(r, 1);

            if (rv == NGX_ERROR) {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                break;
            }

            if (rv == NGX_DECLINED) {
                b = ngx_http_header_in(r);

                ngx_http_buf_str(&r->request_line, b,
                                 ngx_http_buf_off(b, r->request_start),
                                 b->end - b->start);

                NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                              "client sent too long URI");
                ngx_http_finalize_request(r, NGX_HTTP_REQUEST_URI_TOO_LARGE);
                break;
            }
        }
    }

    c = ngx_safe_event_connection(rev);

    ngx_http_run_posted_requests(c);
}


/*
 * The URI parts from the parser's positions, which for HTTP/1 are in
 * r->header_in (HTTP/2 and HTTP/3, not built, keep theirs elsewhere and
 * would need their buffer here).
 */
ngx_int_t
ngx_http_process_request_uri(ngx_http_request_t *r)
{
    u_char                    *p;
    size_t                     len, us, ue, x;
    ngx_buf_t                 *b;
    ngx_http_core_srv_conf_t  *_Static cscf;

    b = ngx_http_header_in(r);

    us = ngx_http_buf_off(b, r->uri_start);
    ue = ngx_http_buf_off(b, r->uri_end);

    if (r->args_start) {
        len = ngx_http_buf_off(b, r->args_start) - 1 - us;
    } else {
        len = ue - us;
    }

    if (r->complex_uri || r->quoted_uri || r->empty_path_in_uri) {

        if (r->empty_path_in_uri) {
            len++;
        }

        p = ngx_http_pnalloc(r, len);
        if (p == NULL) {
            ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
            return NGX_ERROR;
        }

        /* a block of the request's pool */
        ngx_safe_str_set(&r->uri, p, len);

        cscf = ngx_http_srv_conf(r);

        if (ngx_http_parse_complex_uri(r, cscf->merge_slashes) != NGX_OK) {
            ngx_safe_str_shrink(&r->uri, 0);

            NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                          "client sent invalid request");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }

        b = ngx_http_header_in(r);

    } else {
        ngx_http_buf_str(&r->uri, b, us, us + len);
    }

    ngx_http_buf_str(&r->unparsed_uri, b, us, ue);

    r->valid_unparsed_uri = r->empty_path_in_uri ? 0 : 1;

    if (r->uri_ext) {
        x = ngx_http_buf_off(b, r->uri_ext);

        if (r->args_start) {
            ngx_http_buf_str(&r->exten, b, x,
                             ngx_http_buf_off(b, r->args_start) - 1);
        } else {
            ngx_http_buf_str(&r->exten, b, x, ue);
        }
    }

    if (r->args_start && r->uri_end > r->args_start) {
        ngx_http_buf_str(&r->args, b, ngx_http_buf_off(b, r->args_start), ue);
    }

#if (NGX_WIN32)
    {
    u_char  *p, *last;

    p = r->uri.data;
    last = r->uri.data + r->uri.len;

    while (p < last) {

        if (*p++ == ':') {

            /*
             * this check covers "::$data", "::$index_allocation" and
             * ":$i30:$index_allocation"
             */

            if (p < last && *p == '$') {
                NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                              "client sent unsafe win32 URI");
                ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
                return NGX_ERROR;
            }
        }
    }

    p = r->uri.data + r->uri.len - 1;

    while (p > r->uri.data) {

        if (*p == ' ') {
            p--;
            continue;
        }

        if (*p == '.') {
            p--;
            continue;
        }

        break;
    }

    if (p != r->uri.data + r->uri.len - 1) {
        r->uri.len = p + 1 - r->uri.data;
        ngx_http_set_exten(r);
    }

    }
#endif

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http uri: \"%V\"", &r->uri);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http args: \"%V\"", &r->args);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http exten: \"%V\"", &r->exten);

    return NGX_OK;
}


static void
ngx_http_process_request_headers(ngx_event_t *rev)
{
    u_char                     *lc;
    size_t                      len, ns, ne, vs, ve;
    ssize_t                     n;
    ngx_int_t                   rc, rv;
    ngx_buf_t                  *b;
    ngx_table_elt_t            *h;
    ngx_connection_t           *c;
    ngx_http_header_t          *_Static _Nullable hh;
    ngx_http_request_t         *r;
    ngx_http_core_srv_conf_t   *_Static cscf;
    ngx_http_core_main_conf_t  *_Static cmcf;

    c = ngx_safe_event_connection(rev);
    r = ngx_http_conn_request(c);

    if (r == NULL) {
        ngx_http_conn_no_request(c);
        return;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, rev->log, 0,
                   "http process request header line");

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
        c->timedout = 1;
        ngx_http_close_request(r, NGX_HTTP_REQUEST_TIME_OUT);
        return;
    }

    cmcf = ngx_http_main_conf(r);

    rc = NGX_AGAIN;

    for ( ;; ) {

        if (rc == NGX_AGAIN) {

            b = ngx_http_header_in(r);

            if (b->pos == b->end) {

                rv = ngx_http_alloc_large_header_buffer(r, 0);

                if (rv == NGX_ERROR) {
                    ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                    break;
                }

                if (rv == NGX_DECLINED) {
                    r->lingering_close = 1;

                    if (r->header_name_start == NULL) {
                        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                                      "client sent too large request");
                        ngx_http_finalize_request(r,
                                            NGX_HTTP_REQUEST_HEADER_TOO_LARGE);
                        break;
                    }

                    b = ngx_http_header_in(r);

                    ns = ngx_http_buf_off(b, r->header_name_start);
                    len = (b->end - b->start) - ns;

                    if (len > NGX_MAX_ERROR_STR - 300) {
                        len = NGX_MAX_ERROR_STR - 300;
                    }

                    NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                                 "client sent too long header line: \"%*s...\"",
                                 NGX_SAFE_BYTES(b->start + ns, len));

                    ngx_http_finalize_request(r,
                                            NGX_HTTP_REQUEST_HEADER_TOO_LARGE);
                    break;
                }
            }

            n = ngx_http_read_request_header(r);

            if (n == NGX_AGAIN || n == NGX_ERROR) {
                break;
            }
        }

        /* the host header could change the server configuration context */
        cscf = ngx_http_srv_conf(r);

        rc = ngx_http_parse_header_line_in(r, cscf->underscores_in_headers);

        if (rc == NGX_OK) {

            b = ngx_http_header_in(r);

            ns = ngx_http_buf_off(b, r->header_name_start);

            r->request_length += (b->pos - b->start) - ns;

            if (r->invalid_header && cscf->ignore_invalid_headers) {

                /* there was error while a header line parsing */

                ve = ngx_http_buf_off(b, r->header_end);

                NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                             "client sent invalid header line: \"%*s\"",
                             NGX_SAFE_BYTES(b->start + ns, ve - ns));
                continue;
            }

            /* a header line has been parsed successfully */

            if (r->headers_in.count++ >= cscf->max_headers) {
                r->lingering_close = 1;
                NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                              "client sent too many header lines");
                ngx_http_finalize_request(r,
                                          NGX_HTTP_REQUEST_HEADER_TOO_LARGE);
                break;
            }

            ne = ngx_http_buf_off(b, r->header_name_end);
            vs = ngx_http_buf_off(b, r->header_start);
            ve = ngx_http_buf_off(b, r->header_end);

            h = ngx_http_header_list_push(&r->headers_in.headers);
            if (h == NULL) {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                break;
            }

            h->hash = r->header_hash;

            /* the name and the value stay in the header buffer, each cut by
               a NUL written over the byte after it (':' or CR/LF) */

            b = ngx_http_header_in(r);

            ngx_http_buf_str(&h->key, b, ns, ne);
            b->start[ne] = '\0';

            ngx_http_buf_str(&h->value, b, vs, ve);
            b->start[ve] = '\0';

            lc = ngx_http_pnalloc(r, h->key.len);
            if (lc == NULL) {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                break;
            }

            h->lowcase_key = lc;

            if (h->key.len == r->lowcase_index) {
                ngx_memcpy(lc, r->lowcase_header, h->key.len);

            } else {
                ngx_strlow(lc, h->key.data, h->key.len);
            }

            hh = ngx_http_headers_in_find(cmcf, h->hash, lc, h->key.len);

            if (hh && ngx_http_header_call(hh, r, h) != NGX_OK) {
                break;
            }

            continue;
        }

        if (rc == NGX_HTTP_PARSE_HEADER_DONE) {

            /* a whole header has been parsed successfully */

            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http header done");

            b = ngx_http_header_in(r);

            r->request_length += (b->pos - b->start)
                                 - ngx_http_buf_off(b, r->header_name_start);

            r->http_state = NGX_HTTP_PROCESS_REQUEST_STATE;

            rc = ngx_http_process_request_header(r);

            if (rc != NGX_OK) {
                break;
            }

            ngx_http_process_request(r);

            break;
        }

        if (rc == NGX_AGAIN) {

            /* a header line parsing is still not complete */

            continue;
        }

        /* rc == NGX_HTTP_PARSE_INVALID_HEADER */

        b = ngx_http_header_in(r);

        ns = ngx_http_buf_off(b, r->header_name_start);
        ve = ngx_http_buf_off(b, r->header_end);

        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                     "client sent invalid header line: \"%*s\\x%02xd...\"",
                     NGX_SAFE_BYTES(b->start + ns, ve - ns),
                     NGX_SAFE_CINT(b->start[ve]));

        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        break;
    }

    ngx_http_run_posted_requests(c);
}


static ssize_t
ngx_http_read_request_header(ngx_http_request_t *r)
{
    ssize_t                    n;
    ngx_buf_t                 *b;
    ngx_event_t               *rev;
    ngx_connection_t          *c;
    ngx_http_core_srv_conf_t  *_Static cscf;

    c = r->connection;
    rev = c->read;
    b = ngx_http_header_in(r);

    n = b->last - b->pos;

    if (n > 0) {
        return n;
    }

    if (rev->ready) {
        n = ngx_safe_connection_recv(c, ngx_http_buf_free_space(b),
                                     b->end - b->last);
    } else {
        n = NGX_AGAIN;
    }

    if (n == NGX_AGAIN) {
        if (!rev->timer_set) {
            cscf = ngx_http_srv_conf(r);
            ngx_safe_add_timer(rev, cscf->client_header_timeout);
        }

        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            c = ngx_safe_event_connection(rev);
            ngx_http_close_main_request(c, NGX_HTTP_INTERNAL_SERVER_ERROR);
            return NGX_ERROR;
        }

        return NGX_AGAIN;
    }

    if (n == 0) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                      "client prematurely closed connection");
    }

    if (n == 0 || n == NGX_ERROR) {
        c->error = 1;
        ngx_safe_log_set_action(c->log, "reading client request headers");

        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return NGX_ERROR;
    }

    ngx_safe_buf_set_data(b, b->pos - b->start, b->last - b->start + n);

    return n;
}


static ngx_int_t
ngx_http_alloc_large_header_buffer(ngx_http_request_t *r,
    ngx_uint_t request_line)
{
    u_char                    *_Unchecked _Nullable old;
    u_char                    *_Unchecked new;
    size_t                     oldoff, pos, n;
    ngx_int_t                  rc;
    ngx_buf_t                 *b, *hb;
    ngx_http_core_srv_conf_t  *_Static cscf;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http alloc large header buffer");

    hb = ngx_http_header_in(r);

    if (request_line && r->state == 0) {

        /* the client fills up the buffer with "\r\n" */

        ngx_safe_buf_set_data(hb, 0, 0);

        return NGX_OK;
    }

    old = request_line ? r->request_start : r->header_name_start;

    cscf = ngx_http_srv_conf(r);

    pos = hb->pos - hb->start;
    oldoff = 0;

    if (r->state != 0) {
        oldoff = ngx_http_buf_off(hb, old);

        if (pos - oldoff >= cscf->large_client_header_buffers.size) {
            return NGX_DECLINED;
        }
    }

    b = ngx_http_large_header_buffer(r, cscf, &rc);
    if (b == NULL) {
        return rc;
    }

    if (r->state == 0) {
        /*
         * r->state == 0 means that a header line was parsed successfully
         * and we do not need to copy incomplete header line and
         * to relocate the parser header pointers
         */

        ngx_http_set_header_in(r, b);

        return NGX_OK;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http large header copy: %uz", pos - oldoff);

    n = pos - oldoff;

    if (n > (size_t) (b->end - b->start)) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, r->connection->log, 0,
                      "too large header to copy");
        return NGX_ERROR;
    }

    hb = ngx_http_header_in(r);

    ngx_memcpy(b->start, hb->start + oldoff, n);

    ngx_safe_buf_set_data(b, n, n);

    new = b->start;

    ngx_http_set_header_in(r, b);

    ngx_http_move_parser_positions(r, request_line, old, new);

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_header_line(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    ngx_http_headers_in_append(r, h, offset);

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_unique_header_line(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    ngx_table_elt_t  *prev;

    prev = ngx_http_headers_in_field(&r->headers_in, offset);

    if (prev == NULL) {
        ngx_http_headers_in_append(r, h, offset);
        return NGX_OK;
    }

    NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                  "client sent duplicate header line: \"%V: %V\", "
                  "previous value: \"%V: %V\"",
                  NGX_SAFE_STR(&h->key), NGX_SAFE_STR(&h->value),
                  NGX_SAFE_STR(&prev->key), NGX_SAFE_STR(&prev->value));

    ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);

    return NGX_ERROR;
}


static ngx_int_t
ngx_http_process_host(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    ngx_int_t         rc;
    ngx_str_t         host;
    in_port_t         port;
    ngx_table_elt_t  *prev;

    prev = r->headers_in.host;

    if (prev) {
        NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                      "client sent duplicate host header: \"%V: %V\", "
                      "previous value: \"%V: %V\"",
                      NGX_SAFE_STR(&h->key), NGX_SAFE_STR(&h->value),
                  NGX_SAFE_STR(&prev->key), NGX_SAFE_STR(&prev->value));
        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return NGX_ERROR;
    }

    ngx_http_headers_in_append(r, h, offset);

    host = h->value;

    rc = ngx_http_validate_host(&host, &port, r->pool, 0);

    if (rc == NGX_DECLINED) {
        NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                      "client sent invalid host header");
        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return NGX_ERROR;
    }

    if (rc == NGX_ERROR) {
        ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return NGX_ERROR;
    }

    if (r->headers_in.server.len) {
        return NGX_OK;
    }

    if (ngx_http_set_virtual_server(r, &host) == NGX_ERROR) {
        return NGX_ERROR;
    }

    /* host is in the header buffer or the request's pool */
    ngx_safe_str_set(&r->headers_in.server, host.data, host.len);
    r->port = port;

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_connection(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    if (ngx_http_process_header_line(r, h, offset) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_find_bytes(h->value.data, h->value.len, 0, "close", 5, 1)
        >= 0)
    {
        r->headers_in.connection_type = NGX_HTTP_CONNECTION_CLOSE;

    } else if (ngx_http_find_bytes(h->value.data, h->value.len, 0,
                                   "keep-alive", 10, 1)
               >= 0)
    {
        r->headers_in.connection_type = NGX_HTTP_CONNECTION_KEEP_ALIVE;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_proxy_connection(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    if (r->http_version >= NGX_HTTP_VERSION_20) {
        NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                      "client sent \"Proxy-Connection\" header");
        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_user_agent(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    size_t    len;
    ssize_t   msie;
    u_char   *user_agent;

    if (ngx_http_process_header_line(r, h, offset) != NGX_OK) {
        return NGX_ERROR;
    }

    /* check some widespread browsers while the header is in CPU cache */

    user_agent = h->value.data;
    len = h->value.len;

    msie = ngx_http_find_bytes(user_agent, len, 0, "MSIE ", 5, 0);

    if (msie >= 0 && (size_t) msie + 7 < len) {

        r->headers_in.msie = 1;

        if (user_agent[msie + 6] == '.') {

            switch (user_agent[msie + 5]) {
            case '4':
            case '5':
                r->headers_in.msie6 = 1;
                break;
            case '6':
                if (ngx_http_find_bytes(user_agent, len, msie + 8, "SV1", 3,
                                        0)
                    < 0)
                {
                    r->headers_in.msie6 = 1;
                }
                break;
            }
        }

#if 0
        /* MSIE ignores the SSL "close notify" alert */
        if (c->ssl) {
            c->ssl->no_send_shutdown = 1;
        }
#endif
    }

    if (ngx_http_find_bytes(user_agent, len, 0, "Opera", 5, 0) >= 0) {
        r->headers_in.opera = 1;
        r->headers_in.msie = 0;
        r->headers_in.msie6 = 0;
    }

    if (!r->headers_in.msie && !r->headers_in.opera) {

        if (ngx_http_find_bytes(user_agent, len, 0, "Gecko/", 6, 0) >= 0) {
            r->headers_in.gecko = 1;

        } else if (ngx_http_find_bytes(user_agent, len, 0, "Chrome/", 7, 0)
                   >= 0)
        {
            r->headers_in.chrome = 1;

        } else if (ngx_http_find_bytes(user_agent, len, 0, "Safari/", 7, 0)
                   >= 0
                   && ngx_http_find_bytes(user_agent, len, 0, "Mac OS X", 8,
                                          0)
                      >= 0)
        {
            r->headers_in.safari = 1;

        } else if (ngx_http_find_bytes(user_agent, len, 0, "Konqueror", 9, 0)
                   >= 0)
        {
            r->headers_in.konqueror = 1;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_request_header(ngx_http_request_t *r)
{
    u_char                     chunked[] = "chunked";
    ngx_str_t                  server;
    ngx_table_elt_t           *h;
    ngx_http_core_srv_conf_t  *_Static cscf;

    server = r->headers_in.server;

    if (server.len == 0
        && ngx_http_set_virtual_server(r, &server) == NGX_ERROR)
    {
        return NGX_ERROR;
    }

    if (r->headers_in.host == NULL && r->http_version > NGX_HTTP_VERSION_10) {
        NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                   "client sent HTTP/1.1 request without \"Host\" header");
        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return NGX_ERROR;
    }

    h = r->headers_in.content_length;

    if (h) {
        r->headers_in.content_length_n = ngx_atoof(h->value.data,
                                                   h->value.len);

        if (r->headers_in.content_length_n == NGX_ERROR) {
            NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                          "client sent invalid \"Content-Length\" header");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }
    }

    h = r->headers_in.transfer_encoding;

    if (h) {
        if (r->http_version < NGX_HTTP_VERSION_11) {
            NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                          "client sent HTTP/1.0 request with "
                          "\"Transfer-Encoding\" header");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }

        if (h->value.len == 7
            && ngx_strncasecmp(h->value.data, chunked, 7) == 0)
        {
            if (r->headers_in.content_length) {
                NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                              "client sent \"Content-Length\" and "
                              "\"Transfer-Encoding\" headers "
                              "at the same time");
                ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
                return NGX_ERROR;
            }

            r->headers_in.chunked = 1;

        } else {
            NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                          "client sent unknown \"Transfer-Encoding\": \"%V\"",
                          NGX_SAFE_STR(&h->value));
            ngx_http_finalize_request(r, NGX_HTTP_NOT_IMPLEMENTED);
            return NGX_ERROR;
        }
    }

    if (r->headers_in.connection_type == NGX_HTTP_CONNECTION_KEEP_ALIVE) {
        h = r->headers_in.keep_alive;

        if (h) {
            r->headers_in.keep_alive_n = ngx_atotm(h->value.data,
                                                   h->value.len);
        }
    }

    cscf = ngx_http_srv_conf(r);

    if (r->method == NGX_HTTP_CONNECT) {
        if (r->http_version != NGX_HTTP_VERSION_11 || !cscf->allow_connect) {
            NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                          "client sent CONNECT method");
            ngx_http_finalize_request(r, NGX_HTTP_NOT_ALLOWED);
            return NGX_ERROR;
        }

        if (r->headers_in.content_length_n > 0 || r->headers_in.chunked) {
            NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                          "client sent CONNECT request with body");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }
    }

    if (r->method == NGX_HTTP_TRACE) {
        NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                      "client sent TRACE method");
        ngx_http_finalize_request(r, NGX_HTTP_NOT_ALLOWED);
        return NGX_ERROR;
    }

    return NGX_OK;
}


void
ngx_http_process_request(ngx_http_request_t *r)
{
    ngx_connection_t  *c;

    c = r->connection;

#if (NGX_HTTP_SSL)

    if (r->http_connection->ssl) {
        long                      rc;
        X509                     *cert;
        const char               *s;
        ngx_http_ssl_srv_conf_t  *sscf;

        if (c->ssl == NULL) {
            NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                          "client sent plain HTTP request to HTTPS port");
            ngx_http_finalize_request(r, NGX_HTTP_TO_HTTPS);
            return;
        }

        sscf = ngx_http_get_module_srv_conf(r, ngx_http_ssl_module);

        if (sscf->verify) {
            rc = SSL_get_verify_result(c->ssl->connection);

            if (rc != X509_V_OK
                && (sscf->verify != 3 || !ngx_ssl_verify_error_optional(rc)))
            {
                ngx_log_error(NGX_LOG_INFO, c->log, 0,
                              "client SSL certificate verify error: (%l:%s)",
                              rc, X509_verify_cert_error_string(rc));

                ngx_ssl_remove_cached_session(c->ssl->session_ctx,
                                       (SSL_get0_session(c->ssl->connection)));

                ngx_http_finalize_request(r, NGX_HTTPS_CERT_ERROR);
                return;
            }

            if (sscf->verify == 1) {
                cert = SSL_get_peer_certificate(c->ssl->connection);

                if (cert == NULL) {
                    NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                                  "client sent no required SSL certificate");

                    ngx_ssl_remove_cached_session(c->ssl->session_ctx,
                                       (SSL_get0_session(c->ssl->connection)));

                    ngx_http_finalize_request(r, NGX_HTTPS_NO_CERT);
                    return;
                }

                X509_free(cert);
            }

            if (ngx_ssl_ocsp_get_status(c, &s) != NGX_OK) {
                ngx_log_error(NGX_LOG_INFO, c->log, 0,
                              "client SSL certificate verify error: %s", s);

                ngx_ssl_remove_cached_session(c->ssl->session_ctx,
                                       (SSL_get0_session(c->ssl->connection)));

                ngx_http_finalize_request(r, NGX_HTTPS_CERT_ERROR);
                return;
            }
        }
    }

#endif

    if (c->read->timer_set) {
        ngx_safe_del_timer(c->read);
    }

#if (NGX_STAT_STUB)
    (void) ngx_atomic_fetch_add(ngx_stat_reading, -1);
    r->stat_reading = 0;
    (void) ngx_atomic_fetch_add(ngx_stat_writing, 1);
    r->stat_writing = 1;
#endif

    ngx_http_set_event_handler(c->read, ngx_http_request_handler);
    ngx_http_set_event_handler(c->write, ngx_http_request_handler);
    ngx_http_set_read_handler(r, ngx_http_block_reading);

    if (ngx_http_read_early_body(r) != NGX_OK) {
        return;
    }

    ngx_http_handler(r);
}


static ngx_int_t
ngx_http_read_early_body(ngx_http_request_t *r)
{
    ngx_int_t                  rc;
    ngx_http_core_loc_conf_t  *_Static clcf;
    ngx_http_core_srv_conf_t  *_Static cscf;

    cscf = ngx_http_srv_conf(r);

    rc = ngx_http_test_early_read(r, cscf);

    if (rc == NGX_ERROR) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return NGX_DONE;
    }

    if (rc == NGX_OK) {
        return NGX_OK;
    }

    /* rc == NGX_DECLINED */

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http client request body early read");

    clcf = ngx_http_loc_conf(r);

    if (r->headers_in.content_length_n != -1
        && !r->discard_body
        && clcf->client_max_body_size
        && clcf->client_max_body_size < r->headers_in.content_length_n)
    {
        NGX_SAFE_LOG(NGX_LOG_ERR, r->connection->log, 0,
                      "client intended to send too large body: %O bytes",
                      NGX_SAFE_OFF(r->headers_in.content_length_n));

        r->expect_tested = 1;
        (void) ngx_http_discard_request_body(r);
        ngx_http_finalize_request(r, NGX_HTTP_REQUEST_ENTITY_TOO_LARGE);
        return NGX_DONE;
    }

    rc = ngx_http_read_early_body_then_run(r);

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_finalize_request(r, rc);
        return NGX_DONE;
    }

    ngx_http_finalize_request(r, NGX_DONE);

    return NGX_DONE;
}


ngx_int_t
ngx_http_validate_host(ngx_str_t *host, in_port_t *portp, ngx_pool_t *pool,
    ngx_uint_t alloc)
{
    u_char     *h, *p, ch;
    size_t      i, dot_pos, host_len;
    ngx_int_t   port;

    enum {
        sw_host_start = 0,
        sw_host,
        sw_host_ip_literal,
        sw_host_end,
        sw_port,
    } state;

    dot_pos = host->len;
    host_len = host->len;
    port = 0;

    h = host->data;

    state = sw_host_start;

    for (i = 0; i < host->len; i++) {
        ch = h[i];

        switch (state) {

        case sw_host_start:

            if (ch == '[') {
                state = sw_host_ip_literal;
                break;
            }

            state = sw_host;

            /* fall through */

        case sw_host:

            if (ch >= 'A' && ch <= 'Z') {
                alloc = 1;
                break;
            }

            if (ch >= 'a' && ch <= 'z') {
                break;
            }

            if (ch >= '0' && ch <= '9') {
                break;
            }

            switch (ch) {
            case ':':
                host_len = i;
                state = sw_port;
                break;
            case '-':
                break;
            case '.':
                if (dot_pos == i - 1) {
                    return NGX_DECLINED;
                }
                dot_pos = i;
                break;
            case '_':
            case '~':
                /* unreserved */
                break;
            case '!':
            case '$':
            case '&':
            case '\'':
            case '(':
            case ')':
            case '*':
            case '+':
            case ',':
            case ';':
            case '=':
                /* sub-delims */
                break;
            case '%':
                /* pct-encoded */
                break;
            default:
                return NGX_DECLINED;
            }
            break;

        case sw_host_ip_literal:

            if (ch >= 'A' && ch <= 'Z') {
                alloc = 1;
                break;
            }

            if (ch >= 'a' && ch <= 'z') {
                break;
            }

            if (ch >= '0' && ch <= '9') {
                break;
            }

            switch (ch) {
            case ':':
                break;
            case ']':
                host_len = i + 1;
                state = sw_host_end;
                break;
            case '-':
                break;
            case '.':
                if (dot_pos == i - 1) {
                    return NGX_DECLINED;
                }
                dot_pos = i;
                break;
            case '_':
            case '~':
                /* unreserved */
                break;
            case '!':
            case '$':
            case '&':
            case '\'':
            case '(':
            case ')':
            case '*':
            case '+':
            case ',':
            case ';':
            case '=':
                /* sub-delims */
                break;
            default:
                return NGX_DECLINED;
            }
            break;

        case sw_host_end:

            if (ch == ':') {
                state = sw_port;
                break;
            }
            return NGX_DECLINED;

        case sw_port:

            if (ch >= '0' && ch <= '9') {
                if (port >= 6553 && (port > 6553 || (ch - '0') > 5)) {
                    return NGX_DECLINED;
                }

                port = port * 10 + (ch - '0');
                break;
            }
            return NGX_DECLINED;
        }
    }

    if (state == sw_host_ip_literal) {
        return NGX_DECLINED;
    }

    if (dot_pos == host_len - 1) {
        host_len--;
    }

    if (host_len == 0) {
        return NGX_DECLINED;
    }

    if (alloc) {
        p = ngx_http_pool_pnalloc(pool, host_len);
        if (p == NULL) {
            return NGX_ERROR;
        }

        ngx_strlow(p, h, host_len);

        /* a block of pool, which the caller passes for host's owner */
        ngx_safe_str_set(host, p, host_len);

    } else {
        ngx_safe_str_shrink(host, host_len);
    }

    if (portp) {
        *portp = port;
    }

    return NGX_OK;
}


ngx_int_t
ngx_http_set_virtual_server(ngx_http_request_t *r, ngx_str_t *host)
{
    ngx_int_t                  rc;
    ngx_http_connection_t     *hc;
    ngx_http_core_loc_conf_t  *_Static clcf;
    ngx_http_core_srv_conf_t  *_Static _Nullable cscf;

    hc = r->http_connection;

#if (NGX_HTTP_SSL && defined SSL_CTRL_SET_TLSEXT_HOSTNAME)

    if (hc->ssl_servername) {
        if (hc->ssl_servername->len == host->len
            && ngx_strncmp(hc->ssl_servername->data,
                           host->data, host->len) == 0)
        {
#if (NGX_PCRE)
            if (hc->ssl_servername_regex
                && ngx_http_regex_exec(r, hc->ssl_servername_regex,
                                          hc->ssl_servername) != NGX_OK)
            {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                return NGX_ERROR;
            }
#endif
            return NGX_OK;
        }
    }

#endif

    cscf = ngx_http_find_virtual_server(r->connection,
                                        hc->addr_conf->virtual_names,
                                        host, r, &rc);

    if (rc == NGX_ERROR) {
        ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return NGX_ERROR;
    }

#if (NGX_HTTP_SSL && defined SSL_CTRL_SET_TLSEXT_HOSTNAME)

    if (hc->ssl_servername) {
        ngx_http_ssl_srv_conf_t  *sscf;

        if (rc == NGX_DECLINED) {
            cscf = hc->addr_conf->default_server;
            rc = NGX_OK;
        }

        sscf = ngx_http_get_module_srv_conf(cscf->ctx, ngx_http_ssl_module);

        if (sscf->verify) {
            NGX_SAFE_LOG(NGX_LOG_INFO, r->connection->log, 0,
                          "client attempted to request the server name "
                          "different from the one that was negotiated");
            ngx_http_finalize_request(r, NGX_HTTP_MISDIRECTED_REQUEST);
            return NGX_ERROR;
        }
    }

#endif

    if (rc == NGX_DECLINED || cscf == NULL) {
        return NGX_OK;
    }

    ngx_http_set_request_server(r, cscf);

    clcf = ngx_http_loc_conf(r);

    ngx_http_set_connection_log(r->connection, clcf);

    return NGX_OK;
}


/* the server named host, or null with *rc NGX_DECLINED (none) or NGX_ERROR */
static ngx_http_core_srv_conf_t *_Static _Nullable
ngx_http_find_virtual_server(const ngx_connection_t *c,
    ngx_http_virtual_names_t *_Static _Nullable virtual_names,
    ngx_str_t *host, const ngx_http_request_t *_Nullable r, ngx_int_t *rc)
{
    ngx_http_core_srv_conf_t  *_Static _Nullable cscf;

    *rc = NGX_DECLINED;

    if (virtual_names == NULL) {
        return NULL;
    }

    cscf = ngx_http_virtual_names_find(virtual_names, host);

    if (cscf) {
        *rc = NGX_OK;
        return cscf;
    }

#if (NGX_PCRE)

    if (host->len && virtual_names->nregex) {
        ngx_int_t                n;
        ngx_uint_t               i;
        ngx_http_server_name_t  *sn;

        sn = virtual_names->regex;

#if (NGX_HTTP_SSL && defined SSL_CTRL_SET_TLSEXT_HOSTNAME)

        if (r == NULL) {
            ngx_http_connection_t  *hc;

            for (i = 0; i < virtual_names->nregex; i++) {

                n = ngx_regex_exec(sn[i].regex->regex, host, NULL, 0);

                if (n == NGX_REGEX_NO_MATCHED) {
                    continue;
                }

                if (n >= 0) {
                    hc = c->data;
                    hc->ssl_servername_regex = sn[i].regex;

                    *rc = NGX_OK;
                    return sn[i].server;
                }

                ngx_log_error(NGX_LOG_ALERT, c->log, 0,
                              ngx_regex_exec_n " failed: %i "
                              "on \"%V\" using \"%V\"",
                              n, host, &sn[i].regex->name);

                *rc = NGX_ERROR;
                return NULL;
            }

            return NULL;
        }

#endif /* NGX_HTTP_SSL && defined SSL_CTRL_SET_TLSEXT_HOSTNAME */

        for (i = 0; i < virtual_names->nregex; i++) {

            n = ngx_http_regex_exec((ngx_http_request_t *) r, sn[i].regex,
                                    host);

            if (n == NGX_DECLINED) {
                continue;
            }

            if (n == NGX_OK) {
                *rc = NGX_OK;
                return sn[i].server;
            }

            *rc = NGX_ERROR;
            return NULL;
        }
    }

#endif /* NGX_PCRE */

    return NULL;
}


static void
ngx_http_request_handler(ngx_event_t *ev)
{
    ngx_connection_t    *c;
    ngx_http_request_t  *r;

    c = ngx_safe_event_connection(ev);
    r = ngx_http_conn_request(c);

    if (r == NULL) {
        ngx_http_conn_no_request(c);
        return;
    }

    ngx_http_log_current_request(c, r);

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http run request: \"%V?%V\"", &r->uri, &r->args);

    if (c->close) {
        ngx_http_main_ref(r->main);
        ngx_http_terminate_request(r, 0);
        ngx_http_run_posted_requests(c);
        return;
    }

    if (ev->delayed && ev->timedout) {
        ev->delayed = 0;
        ev->timedout = 0;
    }

    if (ev->write) {
        ngx_safe_http_write_event(r);

    } else {
        ngx_safe_http_read_event(r);
    }

    ngx_http_run_posted_requests(c);
}


/*
 * Each posted request is found again from the connection: a handler may have
 * freed the request that was active (then c->destroyed is set, or c->data is
 * the next request), so nothing read before the call is used after it.
 */
void
ngx_http_run_posted_requests(ngx_connection_t *c)
{
    ngx_http_request_t         *r, *mr;
    ngx_http_posted_request_t  *pr;

    for ( ;; ) {

        if (c->destroyed) {
            return;
        }

        mr = ngx_http_conn_main(c);

        if (mr == NULL) {
            ngx_http_conn_no_request(c);
            return;
        }

        pr = mr->posted_requests;

        if (pr == NULL) {
            return;
        }

        r = pr->request;

        ngx_http_posted_request_next(mr, pr);

        ngx_http_log_current_request(c, r);

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "http posted request: \"%V?%V\"", &r->uri, &r->args);

        ngx_safe_http_write_event(r);
    }
}


ngx_int_t
ngx_http_post_request(ngx_http_request_t *r,
    ngx_http_posted_request_t *_Nullable pr)
{
    return ngx_http_post_request_to(r, pr);
}


/* pr is the caller's link (in the main request's pool or memory), or null
   for one of r's pool; only stored */
static ngx_int_t
ngx_http_post_request_to(ngx_http_request_t *r,
    ngx_http_posted_request_t *_Unchecked _Nullable pr)
{
    ngx_http_request_t         *mr;
    ngx_http_posted_request_t  *p, *last, *npr;

    mr = r->main;
    last = NULL;

    for (p = mr->posted_requests; p; p = p->next) {
        if (p->request == r) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http request already posted");
            return NGX_OK;
        }

        last = p;
    }

    if (pr == NULL) {
        npr = ngx_http_posted_request_alloc(r);
        if (npr == NULL) {
            return NGX_ERROR;
        }

        ngx_http_posted_request_link(r, last, npr);

        return NGX_OK;
    }

    ngx_http_posted_request_link(r, last, pr);

    return NGX_OK;
}


void
ngx_http_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_connection_t          *c;
    ngx_http_request_t        *pr;
    ngx_http_core_loc_conf_t  *_Static clcf;

    c = r->connection;

    ngx_log_debug5(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http finalize request: %i, \"%V?%V\" a:%d, c:%d",
                   rc, &r->uri, &r->args, r == c->data, r->main->count);

    if (rc == NGX_DONE) {
        ngx_http_finalize_connection(r);
        return;
    }

    if (rc == NGX_OK && r->filter_finalize) {
        c->error = 1;
    }

    if (rc == NGX_DECLINED) {
        r->content_handler = NULL;
        ngx_http_set_write_handler_to(r, ngx_http_run_phases_handler);
        ngx_http_core_run_phases(r);
        return;
    }

    if (r != r->main && r->post_subrequest) {
        rc = ngx_http_post_subrequest_call(r, rc);
        c = r->connection;
    }

    if (rc == NGX_ERROR
        || rc == NGX_HTTP_REQUEST_TIME_OUT
        || rc == NGX_HTTP_CLIENT_CLOSED_REQUEST
        || c->error)
    {
        if (ngx_http_post_action(r) == NGX_OK) {
            return;
        }

        ngx_http_terminate_request(r, rc);
        return;
    }

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE
        || rc == NGX_HTTP_CREATED
        || rc == NGX_HTTP_NO_CONTENT)
    {
        if (rc == NGX_HTTP_CLOSE) {
            c->timedout = 1;
            ngx_http_terminate_request(r, rc);
            return;
        }

        if (r == r->main) {
            if (c->read->timer_set) {
                ngx_safe_del_timer(c->read);
            }

            if (c->write->timer_set) {
                ngx_safe_del_timer(c->write);
            }
        }

        ngx_http_set_event_handler(c->read, ngx_http_request_handler);
        ngx_http_set_event_handler(c->write, ngx_http_request_handler);

        ngx_http_finalize_request(r, ngx_http_special_response_handler(r, rc));
        return;
    }

    if (r != r->main) {

        if (r->buffered || r->postponed) {

            if (ngx_http_set_write_handler(r) != NGX_OK) {
                ngx_http_terminate_request(r, 0);
            }

            return;
        }

        pr = r->parent;

        if (pr == NULL) {
            /* a subrequest always has a parent (ngx_http_subrequest) */
            ngx_abort();
        }

        if (ngx_http_conn_is(c, r) || r->background) {

            if (!r->logged) {

                clcf = ngx_http_loc_conf(r);

                if (clcf->log_subrequest) {
                    ngx_http_log_request(r);
                }

                r->logged = 1;

            } else {
                NGX_SAFE_LOG(NGX_LOG_ALERT, r->connection->log, 0,
                              "subrequest: \"%V?%V\" logged again",
                              NGX_SAFE_STR(&r->uri), NGX_SAFE_STR(&r->args));
            }

            r->done = 1;

            if (r->background) {
                ngx_http_finalize_connection(r);
                return;
            }

            (void) ngx_http_main_unref(r->main);

            ngx_http_set_write_handler_to(r, ngx_http_request_empty_handler);

            pr = r->parent;

            if (pr == NULL) {
                ngx_abort();
            }

            if (pr->postponed && pr->postponed->request == r) {
                pr->postponed = pr->postponed->next;
            }

            ngx_http_conn_set_request(r->connection, pr);

        } else {

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "http finalize non-active request: \"%V?%V\"",
                           &r->uri, &r->args);

            ngx_http_set_write_handler_to(r, ngx_http_request_finalizer);

            if (r->waited) {
                r->done = 1;
            }
        }

        pr = r->parent;

        if (pr == NULL) {
            ngx_abort();
        }

        if (ngx_http_post_request(pr, NULL) != NGX_OK) {
            ngx_http_main_ref(r->main);
            ngx_http_terminate_request(r, 0);
            return;
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "http wake parent request: \"%V?%V\"",
                       &pr->uri, &pr->args);

        return;
    }

    c = r->connection;

    if (r->buffered || c->buffered || r->postponed) {

        if (ngx_http_set_write_handler(r) != NGX_OK) {
            ngx_http_terminate_request(r, 0);
        }

        return;
    }

    if (!ngx_http_conn_is(c, r)) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                      "http finalize non-active request: \"%V?%V\"",
                      NGX_SAFE_STR(&r->uri), NGX_SAFE_STR(&r->args));
        return;
    }

    r->done = 1;

    ngx_http_set_read_handler(r, ngx_http_block_reading);
    ngx_http_set_write_handler_to(r, ngx_http_request_empty_handler);

    if (!r->post_action) {
        r->request_complete = 1;
    }

    if (ngx_http_post_action(r) == NGX_OK) {
        return;
    }

    c = r->connection;

    if (c->read->timer_set) {
        ngx_safe_del_timer(c->read);
    }

    if (c->write->timer_set) {
        c->write->delayed = 0;
        ngx_safe_del_timer(c->write);
    }

    ngx_http_finalize_connection(r);
}


static void
ngx_http_terminate_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_connection_t      *c;
    ngx_http_cleanup_t    *cln;
    ngx_http_request_t    *mr, *ar;

    mr = r->main;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http terminate request count:%d", mr->count);

    mr->terminated = 1;

    if (rc > 0 && (mr->headers_out.status == 0 || mr->connection->sent == 0)) {
        mr->headers_out.status = rc;
    }

    cln = mr->cleanup;
    mr->cleanup = NULL;

    while (cln) {
        ngx_http_cleanup_call(cln);

        cln = cln->next;
    }

    mr = r->main;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http terminate cleanup count:%d blk:%d",
                   mr->count, mr->blocked);

    if (ngx_safe_http_has_write_event_handler(mr)) {

        if (mr->blocked) {
            c = r->connection;
            ar = ngx_http_conn_request(c);

            if (ar == NULL) {
                ngx_http_conn_no_request(c);
                return;
            }

            ar->connection->error = 1;
            ngx_http_set_write_handler_to(ar, ngx_http_request_finalizer);

            return;
        }

        mr->posted_requests = NULL;
        ngx_http_set_write_handler_to(mr, ngx_http_terminate_handler);
        (void) ngx_http_post_request_to(mr,
                                        ngx_http_terminal_posted_request(mr));
        return;
    }

    ngx_http_close_request(mr, rc);
}


static void
ngx_http_terminate_handler(ngx_http_request_t *r)
{
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http terminate handler count:%d", r->count);

    r->count = 1;

    ngx_http_close_request(r, 0);
}


static void
ngx_http_finalize_connection(ngx_http_request_t *r)
{
    ngx_connection_t          *c;
    ngx_http_request_t        *mr;
    ngx_http_core_loc_conf_t  *_Static clcf;

#if (NGX_HTTP_V2)
    if (r->stream) {
        ngx_http_close_request(r, 0);
        return;
    }
#endif

#if (NGX_HTTP_V3)
    if (r->connection->quic) {
        ngx_http_close_request(r, 0);
        return;
    }
#endif

    clcf = ngx_http_loc_conf(r);

    if (r->main->count != 1) {

        if (r->discard_body) {
            ngx_http_set_read_handler(r, ngx_http_discarded_body_handler);
            ngx_safe_add_timer(r->connection->read, clcf->lingering_timeout);

            if (r->lingering_time == 0) {
                r->lingering_time = ngx_http_time_now()
                                      + (time_t) (clcf->lingering_time / 1000);
            }
        }

        ngx_http_close_request(r, 0);
        return;
    }

    mr = r->main;
    c = mr->connection;

    if (c->read->eof) {
        ngx_http_close_request(mr, 0);
        return;
    }

    if (mr->reading_body) {
        mr->keepalive = 0;
        mr->lingering_close = 1;
    }

    if (mr->keepalive
        && clcf->keepalive_min_timeout > 0)
    {
        ngx_http_set_keepalive(c);
        return;
    }

    if (!ngx_safe_worker_exiting()
         && mr->keepalive
         && clcf->keepalive_timeout > 0)
    {
        ngx_http_set_keepalive(c);
        return;
    }

    if (clcf->lingering_close == NGX_HTTP_LINGERING_ALWAYS
        || (clcf->lingering_close == NGX_HTTP_LINGERING_ON
            && (mr->lingering_close
                || ngx_http_header_in(mr)->pos < ngx_http_header_in(mr)->last
                || c->read->ready
                || c->pipeline)))
    {
        ngx_http_set_lingering_close(c);
        return;
    }

    ngx_http_close_request(mr, 0);
}


static ngx_int_t
ngx_http_set_write_handler(ngx_http_request_t *r)
{
    ngx_event_t               *wev;
    ngx_http_core_loc_conf_t  *_Static clcf;

    r->http_state = NGX_HTTP_WRITING_REQUEST_STATE;

    if (r->discard_body) {
        ngx_http_set_read_handler(r, ngx_http_discarded_body_handler);

    } else {
        ngx_http_set_read_handler(r, ngx_http_test_reading);
    }
    ngx_http_set_write_handler_to(r, ngx_http_writer);

    wev = r->connection->write;

    if (wev->ready && wev->delayed) {
        return NGX_OK;
    }

    clcf = ngx_http_loc_conf(r);
    if (!wev->delayed) {
        ngx_safe_add_timer(wev, clcf->send_timeout);
    }

    if (ngx_handle_write_event(wev, clcf->send_lowat) != NGX_OK) {
        ngx_http_close_request(r, 0);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_writer(ngx_http_request_t *r)
{
    ngx_int_t                  rc;
    ngx_event_t               *wev;
    ngx_connection_t          *c;
    ngx_http_core_loc_conf_t  *_Static clcf;

    c = r->connection;
    wev = c->write;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, wev->log, 0,
                   "http writer handler: \"%V?%V\"", &r->uri, &r->args);

    clcf = ngx_http_loc_conf(r->main);

    if (wev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT,
                      "client timed out");
        c->timedout = 1;

        ngx_http_finalize_request(r, NGX_HTTP_REQUEST_TIME_OUT);
        return;
    }

    if (wev->delayed || r->aio) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, wev->log, 0,
                       "http writer delayed");

        if (!wev->delayed) {
            ngx_safe_add_timer(wev, clcf->send_timeout);
        }

        if (ngx_handle_write_event(wev, clcf->send_lowat) != NGX_OK) {
            ngx_http_close_request(r, 0);
        }

        return;
    }

    rc = ngx_http_output_filter(r, NULL);

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http writer output filter: %i, \"%V?%V\"",
                   rc, &r->uri, &r->args);

    if (rc == NGX_ERROR) {
        ngx_http_finalize_request(r, rc);
        return;
    }

    c = r->connection;
    wev = c->write;

    if (r->buffered || r->postponed || (r == r->main && c->buffered)) {

        if (!wev->delayed) {
            ngx_safe_add_timer(wev, clcf->send_timeout);
        }

        if (ngx_handle_write_event(wev, clcf->send_lowat) != NGX_OK) {
            ngx_http_close_request(r, 0);
        }

        return;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, wev->log, 0,
                   "http writer done: \"%V?%V\"", &r->uri, &r->args);

    ngx_http_set_write_handler_to(r, ngx_http_request_empty_handler);

    ngx_http_finalize_request(r, rc);
}


static void
ngx_http_request_finalizer(ngx_http_request_t *r)
{
    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http finalizer done: \"%V?%V\"", &r->uri, &r->args);

    ngx_http_finalize_request(r, 0);
}


void
ngx_http_block_reading(ngx_http_request_t *r)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http reading blocked");

    /* aio does not call this handler */

    if ((ngx_safe_event_flags() & NGX_USE_LEVEL_EVENT)
        && r->connection->read->active)
    {
        if (ngx_safe_del_event(r->connection->read, NGX_READ_EVENT, 0)
            != NGX_OK)
        {
            ngx_http_close_request(r, 0);
        }
    }
}


void
ngx_http_test_reading(ngx_http_request_t *r)
{
    int                n;
    char               buf[1];
    ngx_err_t          err;
    ngx_event_t       *rev;
    ngx_connection_t  *c;

    c = r->connection;
    rev = c->read;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http test reading");

#if (NGX_HTTP_V2)

    if (r->stream) {
        if (c->error) {
            err = 0;
            goto closed;
        }

        return;
    }

#endif

#if (NGX_HTTP_V3)

    if (c->quic) {
        if (rev->error) {
            c->error = 1;
            err = 0;
            goto closed;
        }

        return;
    }

#endif

#if (NGX_HAVE_KQUEUE)

    if (ngx_safe_event_flags() & NGX_USE_KQUEUE_EVENT) {

        if (!rev->pending_eof) {
            return;
        }

        rev->eof = 1;
        c->error = 1;
        err = rev->kq_errno;

        goto closed;
    }

#endif

#if (NGX_HAVE_EPOLLRDHUP)

    if ((ngx_event_flags & NGX_USE_EPOLL_EVENT) && ngx_use_epoll_rdhup) {
        socklen_t  len;

        if (!rev->pending_eof) {
            return;
        }

        rev->eof = 1;
        c->error = 1;

        err = 0;
        len = sizeof(ngx_err_t);

        /*
         * BSDs and Linux return 0 and set a pending error in err
         * Solaris returns -1 and sets errno
         */

        if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, (void *) &err, &len)
            == -1)
        {
            err = ngx_socket_errno;
        }

        goto closed;
    }

#endif

    n = recv(c->fd, buf, 1, MSG_PEEK);

    if (n == 0) {
        rev->eof = 1;
        c->error = 1;
        err = 0;

        goto closed;

    } else if (n == -1) {
        err = ngx_socket_errno;

        if (err != NGX_EAGAIN) {
            rev->eof = 1;
            c->error = 1;

            goto closed;
        }
    }

    /* aio does not call this handler */

    if ((ngx_safe_event_flags() & NGX_USE_LEVEL_EVENT) && rev->active) {

        if (ngx_safe_del_event(rev, NGX_READ_EVENT, 0) != NGX_OK) {
            ngx_http_close_request(r, 0);
        }
    }

    return;

closed:

    if (err) {
        rev->error = 1;
    }

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        c->ssl->no_send_shutdown = 1;
    }
#endif

    NGX_SAFE_LOG(NGX_LOG_INFO, c->log, err,
                  "client prematurely closed connection");

    ngx_http_finalize_request(r, NGX_HTTP_CLIENT_CLOSED_REQUEST);
}


/*
 * Takes the connection: the main request (c->data) is freed half way, and
 * what follows uses only c, its http connection read from c again, and the
 * configuration.
 */
static void
ngx_http_set_keepalive(ngx_connection_t *c)
{
    int                        tcp_nodelay;
    ngx_uint_t                 pipelined;
    ngx_buf_t                 *b;
    ngx_event_t               *rev, *wev;
    ngx_http_request_t        *r;
    ngx_http_connection_t     *hc;
    ngx_http_core_loc_conf_t  *_Static clcf;

    r = ngx_http_conn_request(c);

    if (r == NULL) {
        ngx_http_conn_no_request(c);
        return;
    }

    if (r != r->main) {
        /* only the main request keeps a connection alive
           (ngx_http_finalize_connection) */
        NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                      "http keepalive of a subrequest");
        ngx_abort();
    }

    clcf = ngx_http_loc_conf(r);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "set http keepalive handler");

    ngx_safe_log_set_action(c->log, "closing request");

    b = ngx_http_header_in(r);

    pipelined = b->pos < b->last;

    if (pipelined && b != c->buffer) {

        /*
         * If the large header buffers were allocated while the previous
         * request processing then we do not use c->buffer for
         * the pipelined request (see ngx_http_create_request()).
         *
         * Now we would move the large header buffers to the free list.
         */

        if (ngx_http_keep_pipelined_buffer(r) != NGX_OK) {
            ngx_http_close_request(r, 0);
            return;
        }
    }

    /* guard against recursive call from ngx_http_finalize_connection() */
    r->keepalive = 0;

    /* the free leaves c naming its http connection again */
    ngx_http_free_request(r, 0);

    rev = c->read;

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_close_connection(ngx_safe_event_connection(rev));
        return;
    }

    c = ngx_safe_event_connection(rev);

    wev = c->write;
    ngx_http_set_event_handler(wev, ngx_http_empty_handler);

    if (pipelined) {

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "pipelined request");

        ngx_safe_log_set_action(c->log,
                                "reading client pipelined request line");

        r = ngx_http_create_request(c);
        if (r == NULL) {
            ngx_http_close_connection(c);
            return;
        }

        r->pipeline = 1;

        ngx_http_conn_set_request(c, r);

        c->sent = 0;
        c->destroyed = 0;
        c->pipeline = 1;

        rev = c->read;

        if (rev->timer_set) {
            ngx_safe_del_timer(rev);
        }

        ngx_http_set_event_handler(rev, ngx_http_process_request_line);
        ngx_safe_post_event(rev);
        return;
    }

    /*
     * To keep a memory footprint as small as possible for an idle keepalive
     * connection we try to free c->buffer's memory if it was allocated outside
     * the c->pool.  The large header buffers are always allocated outside the
     * c->pool and are freed too.
     */

    ngx_http_buf_release(c, ngx_http_conn_buffer(c));

    hc = ngx_http_conn_hc(c);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "hc free: %p",
                   hc->free);

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0, "hc busy: %p %i",
                   hc->busy, hc->nbusy);

    ngx_http_free_large_buffers(c, hc);

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        ngx_ssl_free_buffer(c);
    }
#endif

    rev = c->read;
    wev = c->write;

    ngx_http_set_event_handler(rev, ngx_http_keepalive_handler);

    if (wev->active && (ngx_safe_event_flags() & NGX_USE_LEVEL_EVENT)) {
        if (ngx_safe_del_event(wev, NGX_WRITE_EVENT, 0) != NGX_OK) {
            ngx_http_close_connection(c);
            return;
        }
    }

    ngx_safe_log_set_action(c->log, "keepalive");

    if (c->tcp_nopush == NGX_TCP_NOPUSH_SET) {
        if (ngx_tcp_push(c->fd) == -1) {
            ngx_safe_connection_error(c, ngx_socket_errno,
                                      ngx_tcp_push_n " failed");
            ngx_http_close_connection(c);
            return;
        }

        c->tcp_nopush = NGX_TCP_NOPUSH_UNSET;
        tcp_nodelay = ngx_http_tcp_nodelay_and_tcp_nopush() ? 1 : 0;

    } else {
        tcp_nodelay = 1;
    }

    if (tcp_nodelay && clcf->tcp_nodelay && ngx_tcp_nodelay(c) != NGX_OK) {
        ngx_http_close_connection(c);
        return;
    }

#if 0
    /* if ngx_http_request_t was freed then we need some other place */
    r->http_state = NGX_HTTP_KEEPALIVE_STATE;
#endif

    if (clcf->keepalive_min_timeout == 0) {
        c->idle = 1;
        ngx_reusable_connection(c, 1);
    }

    hc = ngx_http_conn_hc(c);

    if (clcf->keepalive_min_timeout > 0
        && clcf->keepalive_timeout > clcf->keepalive_min_timeout)
    {
        hc->keepalive_timeout = clcf->keepalive_timeout
                                - clcf->keepalive_min_timeout;

    } else {
        hc->keepalive_timeout = 0;
    }

    rev = c->read;

    ngx_safe_add_timer(rev, clcf->keepalive_timeout - hc->keepalive_timeout);

    if (rev->ready) {
        ngx_safe_post_event(rev);
    }
}


static void
ngx_http_keepalive_handler(ngx_event_t *rev)
{
    ssize_t                    n;
    ngx_msec_t                 timer;
    ngx_buf_t                 *b;
    ngx_connection_t          *c;
    ngx_http_request_t        *r;
    ngx_http_connection_t     *hc;
    ngx_http_core_srv_conf_t  *_Static cscf;

    c = ngx_safe_event_connection(rev);
    hc = ngx_http_conn_hc(c);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http keepalive handler");

    if (!ngx_safe_worker_exiting()
         && rev->timedout
         && hc->keepalive_timeout > 0)
    {
        c->idle = 1;
        ngx_reusable_connection(c, 1);

        hc = ngx_http_conn_hc(c);

        timer = hc->keepalive_timeout;
        hc->keepalive_timeout = 0;

        ngx_safe_add_timer(rev, timer);

        rev->timedout = 0;
        return;
    }

    if (rev->timedout || c->close) {
        ngx_http_close_connection(c);
        return;
    }

#if (NGX_HAVE_KQUEUE)

    if (ngx_safe_event_flags() & NGX_USE_KQUEUE_EVENT) {
        if (rev->pending_eof) {
            ngx_safe_log_set_handler(c->log, NULL);
            NGX_SAFE_LOG(NGX_LOG_INFO, c->log, rev->kq_errno,
                          "kevent() reported that client %V closed "
                          "keepalive connection", NGX_SAFE_STR(&c->addr_text));
#if (NGX_HTTP_SSL)
            if (c->ssl) {
                c->ssl->no_send_shutdown = 1;
            }
#endif
            ngx_http_close_connection(c);
            return;
        }
    }

#endif

    b = ngx_http_conn_buffer(c);

    if (b->start == NULL) {

        /*
         * The c->buffer's memory was freed by ngx_http_set_keepalive()
         * (ngx_http_buf_release); it is made again with the size it had.
         */

        cscf = ngx_http_ctx_srv_conf(hc->conf_ctx);

        if (ngx_http_buf_alloc(c, b, cscf->client_header_buffer_size)
            != NGX_OK)
        {
            ngx_http_close_connection(c);
            return;
        }
    }

    /*
     * MSIE closes a keepalive connection with RST flag
     * so we ignore ECONNRESET here.
     */

    c->log_error = NGX_ERROR_IGNORE_ECONNRESET;
    ngx_set_socket_errno(0);

    n = ngx_safe_connection_recv(c, ngx_http_buf_free_space(b),
                                 b->end - b->last);
    c->log_error = NGX_ERROR_INFO;

    if (n == NGX_AGAIN) {
        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_http_close_connection(ngx_safe_event_connection(rev));
            return;
        }

        c = ngx_safe_event_connection(rev);

        /*
         * Like ngx_http_set_keepalive() we are trying to not hold
         * c->buffer's memory for a keepalive connection.
         */

        ngx_http_buf_release(c, ngx_http_conn_buffer(c));

        return;
    }

    if (n == NGX_ERROR) {
        ngx_http_close_connection(c);
        return;
    }

    ngx_safe_log_set_handler(c->log, NULL);

    if (n == 0) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, ngx_socket_errno,
                      "client %V closed keepalive connection", NGX_SAFE_STR(&c->addr_text));
        ngx_http_close_connection(c);
        return;
    }

    b = ngx_http_conn_buffer(c);

    ngx_safe_buf_set_data(b, b->pos - b->start, b->last - b->start + n);

    ngx_safe_log_set_handler(c->log, ngx_http_log_error);
    ngx_safe_log_set_action(c->log, "reading client request line");

    c->idle = 0;
    ngx_reusable_connection(c, 0);

    r = ngx_http_create_request(c);
    if (r == NULL) {
        ngx_http_close_connection(c);
        return;
    }

    ngx_http_conn_set_request(c, r);

    c->sent = 0;
    c->destroyed = 0;

    ngx_safe_del_timer(rev);

    ngx_http_set_event_handler(rev, ngx_http_process_request_line);
    ngx_http_process_request_line(rev);
}


static void
ngx_http_set_lingering_close(ngx_connection_t *c)
{
    ngx_event_t               *rev, *wev;
    ngx_http_request_t        *r;
    ngx_http_core_loc_conf_t  *_Static clcf;

    r = ngx_http_conn_request(c);

    if (r == NULL) {
        ngx_http_conn_no_request(c);
        return;
    }

    clcf = ngx_http_loc_conf(r);

    if (r->lingering_time == 0) {
        r->lingering_time = ngx_http_time_now()
                            + (time_t) (clcf->lingering_time / 1000);
    }

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        ngx_int_t  rc;

        c->ssl->shutdown_without_free = 1;

        rc = ngx_ssl_shutdown(c);

        if (rc == NGX_ERROR) {
            ngx_http_close_request(r, 0);
            return;
        }

        if (rc == NGX_AGAIN) {
            c->ssl->handler = ngx_http_set_lingering_close;
            return;
        }
    }
#endif

    rev = c->read;
    ngx_http_set_event_handler(rev, ngx_http_lingering_close_handler);

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        c = ngx_safe_event_connection(rev);
        ngx_http_close_main_request(c, 0);
        return;
    }

    /* an event call may change what c owns: c and r are found again */
    c = ngx_safe_event_connection(rev);

    wev = c->write;
    ngx_http_set_event_handler(wev, ngx_http_empty_handler);

    if (wev->active && (ngx_safe_event_flags() & NGX_USE_LEVEL_EVENT)) {
        if (ngx_safe_del_event(wev, NGX_WRITE_EVENT, 0) != NGX_OK) {
            c = ngx_safe_event_connection(wev);
            ngx_http_close_main_request(c, 0);
            return;
        }
    }

    c = ngx_safe_event_connection(wev);

    if (ngx_shutdown_socket(c->fd, NGX_WRITE_SHUTDOWN) == -1) {
        ngx_safe_connection_error(c, ngx_socket_errno,
                                  ngx_shutdown_socket_n " failed");
        ngx_http_close_main_request(c, 0);
        return;
    }

    c->close = 0;
    ngx_reusable_connection(c, 1);

    rev = c->read;

    ngx_safe_add_timer(rev, clcf->lingering_timeout);

    if (rev->ready) {
        ngx_http_lingering_close_handler(rev);
    }
}


static void
ngx_http_lingering_close_handler(ngx_event_t *rev)
{
    ssize_t                    n;
    ngx_msec_t                 timer;
    ngx_connection_t          *c;
    ngx_http_request_t        *r;
    ngx_http_core_loc_conf_t  *_Static clcf;
    u_char                     buffer[NGX_HTTP_LINGERING_BUFFER_SIZE];

    c = ngx_safe_event_connection(rev);
    r = ngx_http_conn_request(c);

    if (r == NULL) {
        ngx_http_conn_no_request(c);
        return;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http lingering close handler");

    if (rev->timedout || c->close) {
        ngx_http_close_request(r, 0);
        return;
    }

    timer = (ngx_msec_t) r->lingering_time - (ngx_msec_t) ngx_http_time_now();
    if ((ngx_msec_int_t) timer <= 0) {
        ngx_http_close_request(r, 0);
        return;
    }

    do {
        n = ngx_safe_connection_recv(c, buffer,
                                     NGX_HTTP_LINGERING_BUFFER_SIZE);

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "lingering read: %z", n);

        if (n == NGX_AGAIN) {
            break;
        }

        if (n == NGX_ERROR || n == 0) {
            ngx_http_close_request(r, 0);
            return;
        }

    } while (rev->ready);

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        c = ngx_safe_event_connection(rev);
        ngx_http_close_main_request(c, 0);
        return;
    }

    c = ngx_safe_event_connection(rev);
    r = ngx_http_conn_request(c);

    if (r == NULL) {
        ngx_http_conn_no_request(c);
        return;
    }

    clcf = ngx_http_loc_conf(r);

    timer *= 1000;

    if (timer > clcf->lingering_timeout) {
        timer = clcf->lingering_timeout;
    }

    ngx_safe_add_timer(rev, timer);
}


void
ngx_http_empty_handler(ngx_event_t *wev)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, wev->log, 0, "http empty handler");

    return;
}


void
ngx_http_request_empty_handler(ngx_http_request_t *r)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http request empty handler");

    return;
}


ngx_int_t
ngx_http_send_special(ngx_http_request_t *r, ngx_uint_t flags)
{
    ngx_int_t     rc;
    ngx_buf_t    *b;
    ngx_chain_t  *out;
    ngx_chain_t  *_Unchecked outu;

    b = ngx_pcalloc(r->pool, sizeof(ngx_buf_t));
    if (b == NULL) {
        return NGX_ERROR;
    }

    if (flags & NGX_HTTP_LAST) {

        if (r == r->main && !r->post_action) {
            b->last_buf = 1;

        } else {
            b->sync = 1;
            b->last_in_chain = 1;
        }
    }

    if (flags & NGX_HTTP_FLUSH) {
        b->flush = 1;
    }

    /*
     * nginx passes a chain link on its stack; a link holds pool pointers, so
     * here it is one of r's pool, given back once the filters return (they
     * keep no link they are passed, as they could not keep a stack one)
     */

    out = ngx_alloc_chain_link(r->pool);
    if (out == NULL) {
        return NGX_ERROR;
    }

    out->buf = b;
    out->next = NULL;

    outu = out;

    rc = ngx_http_output_chain(r, outu);

    ngx_http_free_chain_link(r, outu);

    return rc;
}


static ngx_int_t
ngx_http_post_action(ngx_http_request_t *r)
{
    ngx_str_t                  action;
    ngx_http_core_loc_conf_t  *_Static clcf;

    clcf = ngx_http_loc_conf(r);

    action = clcf->post_action;

    if (action.data == NULL) {
        return NGX_DECLINED;
    }

    if (r->post_action && r->uri_changes == 0) {
        return NGX_DECLINED;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "post action: \"%V\"", &action);

    (void) ngx_http_main_unref(r->main);

    r->http_version = NGX_HTTP_VERSION_9;
    r->header_only = 1;
    r->post_action = 1;

    ngx_http_set_read_handler(r, ngx_http_block_reading);

    if (action.len && action.data[0] == '/') {
        ngx_http_internal_redirect(r, &action, NULL);

    } else {
        ngx_http_named_location(r, &action);
    }

    return NGX_OK;
}


/*
 * r's connection decides which main request is closed: c->data is the
 * active request, a request of r's main request (a subrequest made active,
 * or the main request itself). r->main must be that one; a stale r whose
 * main is not c's aborts instead of closing another request.
 */
void
ngx_http_close_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_connection_t  *c;

    c = r->connection;

    if (r->main != ngx_http_conn_main(c)) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                      "http close of a request not on its connection");
        ngx_abort();
    }

    ngx_http_close_main_request(c, rc);
}


static void
ngx_http_close_main_request(ngx_connection_t *c, ngx_int_t rc)
{
    ngx_http_request_t  *r;

    r = ngx_http_conn_main(c);

    if (r == NULL) {
        /* a reference dropped after its request was freed: c names no
           request any more (ngx_http_free_request cleared it) */
        NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                      "http close of a request already freed");
        ngx_abort();
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http request count:%d blk:%d", r->count, r->blocked);

    if (ngx_http_main_unref(r) || r->blocked) {
        return;
    }

#if (NGX_HTTP_V2)
    if (r->stream) {
        ngx_http_v2_close_stream(r->stream, rc);
        return;
    }
#endif

    ngx_http_free_request(r, rc);
    ngx_http_close_connection(c);
}


void
ngx_http_free_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_log_t                 *log;
    ngx_http_cleanup_t        *cln;
    ngx_http_log_ctx_t        *ctx;
    ngx_http_core_loc_conf_t  *_Static clcf;

    log = r->connection->log;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0, "http close request");

    if (ngx_http_request_freed(r)) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, log, 0, "http request already closed");
        return;
    }

    cln = r->cleanup;
    r->cleanup = NULL;

    while (cln) {
        ngx_http_cleanup_call(cln);

        cln = cln->next;
    }

#if (NGX_STAT_STUB)

    if (r->stat_reading) {
        (void) ngx_atomic_fetch_add(ngx_stat_reading, -1);
    }

    if (r->stat_writing) {
        (void) ngx_atomic_fetch_add(ngx_stat_writing, -1);
    }

#endif

    if (rc > 0 && (r->headers_out.status == 0 || r->connection->sent == 0)) {
        r->headers_out.status = rc;
    }

    if (!r->logged) {
        ngx_safe_log_set_action(r->connection->log, "logging request");

        ngx_http_log_request(r);
    }

    log = r->connection->log;

    ngx_safe_log_set_action(log, "closing request");

    if (r->connection->timedout
#if (NGX_HTTP_V3)
        && r->connection->quic == NULL
#endif
       )
    {
        clcf = ngx_http_loc_conf(r);

        if (clcf->reset_timedout_connection) {
            ngx_http_reset_on_close(r->connection, log);
        }
    }

    /* the various request strings were allocated from r->pool */
    ctx = ngx_http_log_ctx(log);
    ctx->request = NULL;

    ngx_safe_str_shrink(&r->request_line, 0);

    r->connection->destroyed = 1;

    /*
     * The handle goes before the pool: from here c names the http connection
     * (a block of c->pool), so nothing of this request or of a subrequest in
     * its pool is found from c again (1.31.8 left c->data on the freed
     * request, CVE-2026-137663).
     */

    ngx_http_conn_set_hc(r->connection, r->http_connection);

    /*
     * Setting r->pool to NULL will increase probability to catch double close
     * of request since the request object is allocated from its own pool.
     */

    ngx_http_request_pool_free(r);
}


static void
ngx_http_log_request(ngx_http_request_t *r)
{
    ngx_uint_t                  i, n;
    ngx_http_core_main_conf_t  *_Static cmcf;

    cmcf = ngx_http_main_conf(r);

    n = cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.nelts;

    for (i = 0; i < n; i++) {
        ngx_http_log_phase_call(cmcf, i, r);
    }
}


void
ngx_http_close_connection(ngx_connection_t *c)
{
    ngx_pool_t  *_Owned _Nullable pool;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "close http connection: %d", c->fd);

#if (NGX_HTTP_SSL)

    if (c->ssl) {
        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            c->ssl->handler = ngx_http_close_connection;
            return;
        }
    }

#endif

#if (NGX_HTTP_V3)
    if (c->quic) {
        ngx_http_v3_reset_stream(c);
    }
#endif

#if (NGX_STAT_STUB)
    (void) ngx_atomic_fetch_add(ngx_stat_active, -1);
#endif

    /* c->pool, with the http connection, goes: c names nothing any more */
    c->http_request = 0;

    c->destroyed = 1;

    pool = _Take(c->pool);

    ngx_close_connection(c);

    if (pool) {
        ngx_destroy_pool(pool);
    }
}


/* what the log handlers write after the message: " while <action>",
   ", client: <addr>", then the request's part or the server; its length */
static size_t
ngx_http_log_error_text(ngx_log_t *log, u_char *__counted_by(len) buf,
    size_t len)
{
    size_t                n, off;
    ngx_connection_t     *c;
    ngx_http_log_ctx_t   *ctx;
    const char           *__null_terminated _Nullable action;

    off = 0;

    action = ngx_safe_log_action(log);

    if (action) {
        NGX_SAFE_SNPRINTF(&n, buf, len, " while %s", NGX_SAFE_CSTR(action));
        off += n;
    }

    ctx = ngx_http_log_ctx(log);
    c = ngx_http_log_ctx_connection(ctx);

    NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", client: %V",
                      NGX_SAFE_STR(&c->addr_text));
    off += n;

    return off;
}


/*
 * nginx's log handler type passes buf as a plain pointer to its len bytes,
 * and takes back the end of what was written. The request's part is written
 * by its log_handler (ngx_http_log_error_handler for HTTP/1), a function
 * pointer of the request, with the log ctx's back pointers.
 */
__unsafe static u_char *
ngx_http_log_error(ngx_log_t *log, u_char *buf, size_t len)
{
    size_t                off, n;
    u_char               *__bidi_indexable p;
    ngx_http_request_t   *r;
    ngx_http_log_ctx_t   *ctx;

    p = __unsafe_forge_bidi_indexable(u_char *, buf, len);

    off = ngx_http_log_error_text(log, p, len);

    ctx = __unsafe_forge_single(ngx_http_log_ctx_t *, log->data);

    r = ctx->request;

    if (r) {
        return r->log_handler(r, ctx->current_request,
                              __unsafe_forge_single(u_char *, p + off),
                              len - off);
    }

    NGX_SAFE_SNPRINTF(&n, p + off, len - off, ", server: %V",
                      NGX_SAFE_STR(&ctx->connection->listening->addr_text));

    return __unsafe_forge_single(u_char *, p + off + n);
}


/*
 * ", upstream: ..." for a request with an upstream peer. The upstream
 * struct is nginx's, not restated (its peer name is the balancer's).
 */
__unsafe static size_t
ngx_http_log_upstream_text(ngx_http_request_t *sr,
    u_char *__counted_by(len) buf, size_t len)
{
    size_t                n;
    const char          *__null_terminated uri_separator;
    ngx_http_upstream_t  *u;

    u = sr->upstream;

    if (u == NULL || u->peer.name == NULL) {
        return 0;
    }

    uri_separator = "";

#if (NGX_HAVE_UNIX_DOMAIN)
    if (u->peer.sockaddr && u->peer.sockaddr->sa_family == AF_UNIX) {
        uri_separator = ":";
    }
#endif

    NGX_SAFE_SNPRINTF(&n, buf, len, ", upstream: \"%V%V%s%V\"",
                      NGX_SAFE_STR(&u->schema), NGX_SAFE_STR(u->peer.name),
                      NGX_SAFE_CSTR(uri_separator), NGX_SAFE_STR(&u->uri));

    return n;
}


/* the request's part of a log line; its length */
static size_t
ngx_http_log_request_text(ngx_http_request_t *r, ngx_http_request_t *sr,
    u_char *__counted_by(len) buf, size_t len)
{
    size_t                     n, off, i, s, last;
    ngx_buf_t                 *b;
    ngx_http_core_srv_conf_t  *_Static cscf;

    off = 0;

    cscf = ngx_http_srv_conf(r);

    NGX_SAFE_SNPRINTF(&n, buf, len, ", server: %V",
                      NGX_SAFE_STR(&cscf->server_name));
    off += n;

    if (r->request_line.data == NULL && r->request_start && r->header_in) {
        b = ngx_http_header_in(r);

        s = ngx_http_buf_off(b, r->request_start);
        last = b->last - b->start;

        for (i = s; i < last; i++) {
            if (b->start[i] == CR || b->start[i] == LF) {
                break;
            }
        }

        ngx_http_buf_str(&r->request_line, b, s, i);
    }

    if (r->request_line.len) {
        NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", request: \"%V\"",
                          NGX_SAFE_STR(&r->request_line));
        off += n;
    }

    if (r != sr) {
        NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", subrequest: \"%V\"",
                          NGX_SAFE_STR(&sr->uri));
        off += n;
    }

    off += ngx_http_log_upstream_text(sr, buf + off, len - off);

    if (r->headers_in.host) {
        NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", host: \"%V\"",
                          NGX_SAFE_STR(&r->headers_in.host->value));
        off += n;
    }

    if (r->headers_in.referer) {
        NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", referrer: \"%V\"",
                          NGX_SAFE_STR(&r->headers_in.referer->value));
        off += n;
    }

    return off;
}


/* r->log_handler: buf is a plain pointer to its len bytes, as above */
__unsafe static u_char *
ngx_http_log_error_handler(ngx_http_request_t *r, ngx_http_request_t *sr,
    u_char *buf, size_t len)
{
    u_char  *__bidi_indexable p;

    p = __unsafe_forge_bidi_indexable(u_char *, buf, len);

    return __unsafe_forge_single(u_char *,
                                 p + ngx_http_log_request_text(r, sr, p, len));
}
