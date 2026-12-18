
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_safe_c.h>
#include "ngx_safe_types.h"
#include "ngx_safe_log.h"


/*
 * The distance from base to p, either of them one of the parser's positions
 * (r->request_start and the like), as addresses: those are _Unchecked
 * (safe-c/types/ngx_http.h) and turned into bytes only by ngx_http_in_header
 */
#define ngx_http_offset(p, base)  ((uintptr_t) (p) - (uintptr_t) (base))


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

/*
 * The server ngx_http_find_virtual_server finds, if it finds one. A server's
 * conf is a block of the configuration's pool, which lives as long as the
 * cycle, longer than any connection: _Static.
 */
typedef struct {
    ngx_http_core_srv_conf_t  *_Static _Nullable  cscf;
} ngx_http_found_server_t;

static ngx_int_t ngx_http_find_virtual_server(ngx_connection_t *c,
    ngx_http_virtual_names_t *virtual_names, ngx_str_t *host,
    ngx_http_request_t *r, ngx_http_found_server_t *found);

static void ngx_http_request_handler(ngx_event_t *ev);
static ngx_http_posted_request_t *_Nullable ngx_http_posted_request_pop(
    ngx_http_request_t *mr);
static void ngx_http_terminate_request(ngx_http_request_t *r, ngx_int_t rc);
static void ngx_http_terminate_handler(ngx_http_request_t *r);
static void ngx_http_finalize_connection(ngx_http_request_t *r);
static ngx_int_t ngx_http_set_write_handler(ngx_http_request_t *r);
static void ngx_http_writer(ngx_http_request_t *r);
static void ngx_http_request_finalizer(ngx_http_request_t *r);

static void ngx_http_set_keepalive(ngx_http_request_t *r);
static void ngx_http_keepalive_handler(ngx_event_t *ev);
static void ngx_http_set_lingering_close(ngx_connection_t *c);
static void ngx_http_lingering_close_handler(ngx_event_t *ev);
static ngx_int_t ngx_http_post_action(ngx_http_request_t *r);
static void ngx_http_log_request(ngx_http_request_t *r);

static u_char *ngx_http_log_error(ngx_log_t *log, u_char *buf, size_t len);
static u_char *ngx_http_log_error_handler(ngx_http_request_t *r,
    ngx_http_request_t *sr, u_char *buf, size_t len);

#if (NGX_HTTP_SSL)
static void ngx_http_ssl_handshake(ngx_event_t *rev);
static void ngx_http_ssl_handshake_handler(ngx_connection_t *c);
#endif

static void ngx_http_block_reading_handler(ngx_http_request_t *r);
static void ngx_http_test_reading_handler(ngx_http_request_t *r);
static void ngx_http_request_empty_event_handler(ngx_http_request_t *r);
static void ngx_http_discarded_body_handler(ngx_http_request_t *r);
static void ngx_http_run_phases_handler(ngx_http_request_t *r);
static void ngx_http_empty_event_handler(ngx_event_t *ev);


/* the formats ngx_http_parse_request_line's errors are logged with */
static const char *__null_terminated const  ngx_http_client_errors[] = {

    /* NGX_HTTP_PARSE_INVALID_METHOD */
    "client sent invalid method",

    /* NGX_HTTP_PARSE_INVALID_REQUEST */
    "client sent invalid request",

    /* NGX_HTTP_PARSE_INVALID_VERSION */
    "client sent invalid version",

    /* NGX_HTTP_PARSE_INVALID_09_METHOD */
    "client sent invalid method in HTTP/0.9 request"
};


/* ngx_http_headers_in, a table of handlers that nginx's header declares writable */
#include "ngx_http_request_tables.h"


/*
 * c->data: the http connection while the connection waits for a request
 * (ngx_http_init_connection, ngx_http_set_keepalive), the request being read
 * or run otherwise (ngx_http_wait_request_handler and the keepalive handler
 * set it). Each handler below is installed only for one of the two.
 */
NGX_CONNECTION_DATA_OF(ngx_http_connection_hc, ngx_http_connection_t)
NGX_CONNECTION_DATA_OF(ngx_http_connection_request, ngx_http_request_t)

/* c->log->data is the http log context ngx_http_init_connection sets */
NGX_LOG_DATA_OF(ngx_http_log_ctx, ngx_http_log_ctx_t)

/* r->headers_in.headers is a list of ngx_table_elt_t */
NGX_LIST_OF(ngx_http_header_list, ngx_table_elt_t)

/* the headers_in field an ngx_http_headers_in entry names by offsetof */
NGX_FIELD_AT_PTR_OF(ngx_http_headers_in_at, ngx_http_headers_in_t,
                    ngx_table_elt_t)


/*
 * The two frees of the request lifetime. A request is the first block of its
 * own pool (ngx_http_request_pool_alloc), so destroying the pool frees it; a
 * connection's pool holds the connection's blocks but not the connection, an
 * element of the cycle's array that ngx_close_connection puts back on the
 * free list. The checker cannot tie r to the pool r->pool, so it does not
 * know these calls free r or c's blocks, and does not refuse a use after
 * them. nginx keeps from such a use by counting r's users in r->main->count
 * (ngx_http_close_request frees only at zero) and by c->destroyed, which the
 * checked code below keeps as nginx does.
 */
__unsafe static ngx_http_request_t *_Nullable
ngx_http_request_pool_alloc(ngx_connection_t *c, ngx_http_connection_t *hc,
    size_t size)
{
    ngx_pool_t          *pool;
    ngx_http_request_t  *r;

    pool = ngx_create_pool(size, c->log);
    if (pool == NULL) {
        return NULL;
    }

    r = ngx_pcalloc(pool, sizeof(ngx_http_request_t));
    if (r == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    r->pool = pool;
    r->connection = c;
    r->http_connection = hc;
    r->header_in = hc->busy ? hc->busy->buf : c->buffer;
    r->main = r;

    return r;
}


/*
 * The one place a request is freed. r is the first block of its own pool
 * (ngx_http_request_pool_alloc), so destroying the pool frees r and every
 * block its _In_pool fields point to. The checker is not told that this frees
 * r: a use of r after ngx_http_free_request, or after a call that may reach it
 * (ngx_http_close_request once r->main->count is 0, ngx_http_terminate_request,
 * ngx_http_finalize_request), is not refused, and nginx's count and
 * c->destroyed are what keep it from one. What the checker does hold is that
 * nothing in r's pool is stored into a struct that outlives it (the large
 * header buffers, the connection's buffer and log ctx are blocks of c->pool).
 * r->pool is set to NULL first, so that a second close of r (whose memory the
 * pool may not yet have reused) logs "already closed" as in nginx.
 */
__unsafe static void
ngx_http_request_pool_free(ngx_http_request_t *r)
{
    ngx_pool_t  *pool;

    pool = r->pool;
    r->pool = NULL;

    ngx_destroy_pool(pool);
}


/* the request was freed by ngx_http_request_pool_free */
static ngx_uint_t
ngx_http_request_freed(ngx_http_request_t *r)
{
    return r->pool == NULL;
}


__unsafe static void
ngx_http_connection_free(ngx_connection_t *c)
{
    ngx_pool_t  *pool;

    pool = c->pool;

    ngx_close_connection(c);

    ngx_destroy_pool(pool);
}


/*
 * Blocks of c->pool given back early: c->buffer's bytes and the large header
 * buffers of an idle connection. ngx_pfree frees only a large block, the
 * buffers are allocated as such (their size is client_header_buffer_size or
 * large_client_header_buffers, above the pool's small block limit), and
 * nginx marks a freed c->buffer by a null start or pos, which the code that
 * reads it next checks.
 */
__unsafe static ngx_int_t
ngx_http_buffer_pfree(ngx_connection_t *c, ngx_buf_t *b)
{
    return ngx_pfree(c->pool, b->start);
}


/*
 * The marks clear the other pointer of the pair too: start with a stale end
 * (or pos with a stale last) is a range the buffer's bounds refuse. Nothing
 * reads end or last while the mark is set: ngx_http_wait_request_handler
 * sizes a new c->buffer from client_header_buffer_size, and
 * ngx_http_keepalive_handler (pos marked) still has start and end.
 */
static void
ngx_http_buffer_mark_freed_start(ngx_buf_t *b)
{
    b->start = NULL;
    b->end = NULL;
}


static void
ngx_http_buffer_mark_freed_pos(ngx_buf_t *b)
{
    b->pos = NULL;
    b->last = NULL;
}


__unsafe static void
ngx_http_large_buffer_free(ngx_connection_t *c, ngx_chain_t *ln)
{
    if (ln->buf) {
        ngx_pfree(c->pool, ln->buf->start);
    }

    ngx_free_chain(c->pool, ln);
}


/* ngx_free_chain links cl into c->pool's list of free links */
__unsafe static void
ngx_http_chain_link_free(ngx_connection_t *c, ngx_chain_t *cl)
{
    ngx_free_chain(c->pool, cl);
}


/*
 * New bytes for c->buffer, b, after ngx_http_buffer_pfree gave its old ones
 * back: a block of c->pool, the pool b is in
 */
__unsafe static ngx_int_t
ngx_http_buffer_realloc(ngx_connection_t *c, ngx_buf_t *b, size_t size)
{
    u_char  *p;

    p = ngx_palloc(c->pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    b->start = p;
    b->end = p + size;
    ngx_safe_buf_set_data(b, 0, 0);

    return NGX_OK;
}


/*
 * A listening socket's servers are its ngx_http_port_t (ngx_http_add_listening),
 * whose addrs are naddrs ngx_http_in6_addr_t for an IPv6 socket and naddrs
 * ngx_http_in_addr_t otherwise (ngx_http_add_addrs6, ngx_http_add_addrs).
 */
__unsafe static ngx_http_port_t *
ngx_http_listening_port(ngx_connection_t *c)
{
    return c->listening->servers;
}


__unsafe static ngx_http_in_addr_t *__bidi_indexable
ngx_http_port_addrs(ngx_http_port_t *port)
{
    return __unsafe_forge_bidi_indexable(ngx_http_in_addr_t *, port->addrs,
                                  port->naddrs * sizeof(ngx_http_in_addr_t));
}


#if (NGX_HAVE_INET6)
__unsafe static ngx_http_in6_addr_t *__bidi_indexable
ngx_http_port_addrs6(ngx_http_port_t *port)
{
    return __unsafe_forge_bidi_indexable(ngx_http_in6_addr_t *, port->addrs,
                                  port->naddrs * sizeof(ngx_http_in6_addr_t));
}
#endif


/*
 * The connection log's data, a block of c->pool: its fields are back
 * pointers (_Unchecked) that only the log handlers follow
 */
__unsafe static ngx_http_log_ctx_t *_Nullable
ngx_http_log_ctx_alloc(ngx_connection_t *c)
{
    ngx_http_log_ctx_t  *ctx;

    ctx = ngx_palloc(c->pool, sizeof(ngx_http_log_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }

    ctx->connection = c;
    ctx->request = NULL;
    ctx->current_request = NULL;

    return ctx;
}


/*
 * An http connection, a block of c->pool zeroed. Its fields hold no owner
 * (the configuration's confs and the pool's own large header buffers), which
 * the checker does not see through the pool allocator's result.
 */
__unsafe static ngx_http_connection_t *_Nullable
ngx_http_connection_alloc(ngx_connection_t *c)
{
    return ngx_pcalloc(c->pool, sizeof(ngx_http_connection_t));
}


/*
 * The address's conf, an element of the port's addrs, and its default
 * server's conf ctx: the configuration's, which outlives the connection
 */
__unsafe static void
ngx_http_connection_set_addr_conf(ngx_http_connection_t *hc,
    ngx_http_addr_conf_t *addr_conf)
{
    hc->addr_conf = addr_conf;
    hc->conf_ctx = addr_conf->default_server->ctx;
}


/* c->buffer: a block of c->pool, which lives as long as c */
__unsafe static void
ngx_http_connection_set_buffer(ngx_connection_t *c, ngx_buf_t *b)
{
    c->buffer = b;
}


#if (NGX_HAVE_INET6)
/* memcmp takes void *, a conversion checked code does not make */
__unsafe static ngx_uint_t
ngx_http_in6_addr_eq(const struct in6_addr *a, const struct in6_addr *b)
{
    return ngx_memcmp(a, b, 16) == 0;
}
#endif


/* a server's conf ctx, the one ngx_http_core_server made for it */
__unsafe static ngx_http_conf_ctx_t *
ngx_http_server_ctx(ngx_http_core_srv_conf_t *cscf)
{
    return cscf->ctx;
}


/* the request's confs are ctx's arrays, which live as long as the cycle */
__unsafe static void
ngx_http_request_set_confs(ngx_http_request_t *r, ngx_http_conf_ctx_t *ctx)
{
    r->main_conf = ctx->main_conf;
    r->srv_conf = ctx->srv_conf;
    r->loc_conf = ctx->loc_conf;
}


__unsafe static void
ngx_http_request_set_server(ngx_http_request_t *r, ngx_http_conf_ctx_t *ctx)
{
    r->srv_conf = ctx->srv_conf;
    r->loc_conf = ctx->loc_conf;
}


/* ngx_set_connection_log stores the location's log fields into c->log */
__unsafe static void
ngx_http_set_connection_log(ngx_connection_t *c,
    ngx_http_core_loc_conf_t *clcf)
{
    ngx_set_connection_log(c, clcf->error_log);
}


/*
 * r->ctx holds a pointer per http module, ngx_http_max_module of them (a
 * count fixed once the configuration is read); r->variables a value per
 * indexed variable, cmcf->variables.nelts of them (none is a valid count:
 * the block then has no bytes, and is forged to the field's single pointer,
 * which is read only through ngx_http_request_variables' bounds)
 */
__unsafe static ngx_int_t
ngx_http_request_alloc_ctx(ngx_http_request_t *r,
    ngx_http_core_main_conf_t *cmcf)
{
    void  *v;

    r->ctx = ngx_pcalloc(r->pool, sizeof(void *) * ngx_http_max_module);
    if (r->ctx == NULL) {
        return NGX_ERROR;
    }

    v = ngx_pcalloc(r->pool, cmcf->variables.nelts
                             * sizeof(ngx_http_variable_value_t));
    if (v == NULL) {
        return NGX_ERROR;
    }

    r->variables = __unsafe_forge_single(ngx_http_variable_value_t *, v);

    return NGX_OK;
}


/* r->log_handler, a function pointer field; nginx's log handler calls it */
__unsafe static void
ngx_http_request_set_log_handler(ngx_http_request_t *r)
{
    r->log_handler = ngx_http_log_error_handler;
}


void
ngx_http_init_connection(ngx_connection_t *c)
{
    ngx_uint_t                 i;
    ngx_event_t               *rev;
    struct sockaddr_in        *sin;
    ngx_http_port_t           *port;
    ngx_http_in_addr_t        *addr;
    ngx_http_log_ctx_t        *ctx;
    ngx_http_connection_t     *hc;
    ngx_http_core_srv_conf_t  *cscf;
#if (NGX_HAVE_INET6)
    struct sockaddr_in6       *sin6;
    ngx_http_in6_addr_t       *addr6;
#endif

    hc = ngx_http_connection_alloc(c);
    if (hc == NULL) {
        ngx_http_close_connection(c);
        return;
    }

    ngx_http_connection_hc_set(c, hc);

    /* find the server configuration for the address:port */

    port = ngx_http_listening_port(c);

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

        switch (c->local_sockaddr->sa_family) {

#if (NGX_HAVE_INET6)
        case AF_INET6:
            sin6 = ngx_safe_sockaddr_in6(c->local_sockaddr);

            addr6 = ngx_http_port_addrs6(port);

            /* the last address is "*" */

            for (i = 0; i < port->naddrs - 1; i++) {
                if (ngx_http_in6_addr_eq(&addr6[i].addr6, &sin6->sin6_addr)) {
                    break;
                }
            }

            ngx_http_connection_set_addr_conf(hc, &addr6[i].conf);

            break;
#endif

        default: /* AF_INET */
            sin = ngx_safe_sockaddr_in(c->local_sockaddr);

            addr = ngx_http_port_addrs(port);

            /* the last address is "*" */

            for (i = 0; i < port->naddrs - 1; i++) {
                if (addr[i].addr == sin->sin_addr.s_addr) {
                    break;
                }
            }

            ngx_http_connection_set_addr_conf(hc, &addr[i].conf);

            break;
        }

    } else {

        switch (c->local_sockaddr->sa_family) {

#if (NGX_HAVE_INET6)
        case AF_INET6:
            addr6 = ngx_http_port_addrs6(port);
            ngx_http_connection_set_addr_conf(hc, &addr6[0].conf);
            break;
#endif

        default: /* AF_INET */
            addr = ngx_http_port_addrs(port);
            ngx_http_connection_set_addr_conf(hc, &addr[0].conf);
            break;
        }
    }

    /* the default server configuration for the address:port is set with it */

    ctx = ngx_http_log_ctx_alloc(c);
    if (ctx == NULL) {
        ngx_http_close_connection(c);
        return;
    }

    c->log->connection = c->number;
    ngx_safe_log_set_handler(c->log, ngx_http_log_error);
    ngx_http_log_ctx_set(c->log, ctx);
    ngx_safe_log_set_action(c->log, "waiting for request");

    c->log_error = NGX_ERROR_INFO;

    rev = c->read;
    ngx_safe_event_set_handler(rev, ngx_http_wait_request_handler);
    ngx_safe_event_set_handler(c->write, ngx_http_empty_event_handler);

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

    cscf = ngx_safe_http_core_srv_conf_ctx(hc->conf_ctx);

    ngx_safe_add_timer(rev, cscf->client_header_timeout);
    ngx_reusable_connection(c, 1);

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_close_connection(c);
        return;
    }
}


static void
ngx_http_wait_request_handler(ngx_event_t *rev)
{
    u_char                    *p;
    size_t                     size;
    ssize_t                    n;
    ngx_buf_t                 *b;
    ngx_connection_t          *c;
    ngx_http_request_t        *r;
    ngx_http_connection_t     *hc;
#if (NGX_HTTP_V2)
    ngx_http_v2_srv_conf_t    *h2scf;
#endif
    ngx_http_core_srv_conf_t  *cscf;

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

    hc = ngx_http_connection_hc(c);
    cscf = ngx_safe_http_core_srv_conf_ctx(hc->conf_ctx);

    size = cscf->client_header_buffer_size;

    b = c->buffer;

    if (b == NULL) {
        b = ngx_create_temp_buf(c->pool, size);
        if (b == NULL) {
            ngx_http_close_connection(c);
            return;
        }

        ngx_http_connection_set_buffer(c, b);

    } else if (b->start == NULL) {

        if (ngx_http_buffer_realloc(c, b, size) != NGX_OK) {
            ngx_http_close_connection(c);
            return;
        }
    }

    size = b->end - b->last;

    n = ngx_safe_connection_recv(c, b->start + (b->last - b->start), size);

    if (n == NGX_AGAIN) {

        if (!rev->timer_set) {
            ngx_safe_add_timer(rev, cscf->client_header_timeout);
            ngx_reusable_connection(c, 1);
        }

        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_http_close_connection(c);
            return;
        }

        if (b->pos == b->last) {

            /*
             * We are trying to not hold c->buffer's memory for an
             * idle connection.
             */

            if (ngx_http_buffer_pfree(c, b) == NGX_OK) {
                ngx_http_buffer_mark_freed_start(b);
            }
        }

        return;
    }

    if (n == NGX_ERROR) {
        ngx_http_close_connection(c);
        return;
    }

    if (n == 0) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0, "client closed connection");
        ngx_http_close_connection(c);
        return;
    }

    ngx_safe_buf_set_data(b, b->pos - b->start, b->last - b->start + n);

    if (hc->proxy_protocol) {
        hc->proxy_protocol = 0;

        p = ngx_proxy_protocol_read(c, b->pos, b->last);

        if (p == NULL) {
            ngx_http_close_connection(c);
            return;
        }

        ngx_safe_buf_set_data(b, p - b->start, b->last - b->start);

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

    ngx_http_connection_request_set(c, r);

    ngx_safe_event_set_handler(rev, ngx_http_process_request_line);
    ngx_http_process_request_line(rev);
}


ngx_http_request_t *_Nullable
ngx_http_create_request(ngx_connection_t *c)
{
    ngx_http_request_t        *r;
    ngx_http_log_ctx_t        *ctx;
    ngx_http_core_loc_conf_t  *clcf;

    r = ngx_http_alloc_request(c);
    if (r == NULL) {
        return NULL;
    }

    c->requests++;

    clcf = ngx_safe_http_core_loc_conf(r);

    ngx_http_set_connection_log(c, clcf);

    ctx = ngx_http_log_ctx(c->log);
    ctx->request = r;
    ctx->current_request = r;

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
    ngx_time_t                  tp;
    ngx_http_request_t         *r;
    ngx_http_connection_t      *hc;
    ngx_http_core_srv_conf_t   *cscf;
    ngx_http_core_main_conf_t  *cmcf;

    hc = ngx_http_connection_hc(c);

    cscf = ngx_safe_http_core_srv_conf_ctx(hc->conf_ctx);

    r = ngx_http_request_pool_alloc(c, hc, cscf->request_pool_size);
    if (r == NULL) {
        return NULL;
    }

    r->signature = NGX_HTTP_MODULE;

    ngx_http_request_set_confs(r, hc->conf_ctx);

    ngx_safe_http_set_read_event_handler(r, ngx_http_block_reading_handler);

    if (ngx_http_header_list_init(&r->headers_out.headers, r->pool, 20)
        != NGX_OK)
    {
        ngx_http_request_pool_free(r);
        return NULL;
    }

    if (ngx_http_header_list_init(&r->headers_out.trailers, r->pool, 4)
        != NGX_OK)
    {
        ngx_http_request_pool_free(r);
        return NULL;
    }

    cmcf = ngx_safe_http_core_main_conf(r);

    if (ngx_http_request_alloc_ctx(r, cmcf) != NGX_OK) {
        ngx_http_request_pool_free(r);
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

    ngx_http_request_set_log_handler(r);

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
        ngx_log_error(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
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

    ngx_log_error(NGX_LOG_INFO, c->log, 0, "client closed connection");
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
        ngx_log_error(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
    }

    ngx_http_close_connection(c);
}


#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME

int
ngx_http_ssl_servername(ngx_ssl_conn_t *ssl_conn, int *ad, void *arg)
{
    ngx_http_found_server_t    found;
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

    rc = ngx_http_find_virtual_server(c, hc->addr_conf->virtual_names, &host,
                                      NULL, &found);
    cscf = found.cscf;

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


/*
 * r->header_in, the buffer the request line and headers are read into; only
 * a request made for ngx_http_ssl_certificate, which reads nothing, has none
 */
static ngx_buf_t *
ngx_http_header_in(ngx_http_request_t *r)
{
    ngx_buf_t  *b;

    b = r->header_in;

    if (b == NULL) {
        ngx_abort();
    }

    return b;
}


/*
 * The bytes at p in r->header_in. ngx_http_parse.c sets the request's
 * *_start and *_end pointers into the buffer it parses, header_in, and
 * ngx_http_alloc_large_header_buffer moves them when it copies the line
 * being parsed into a larger buffer. The result is made from header_in's
 * own start..end, so a p outside the buffer, or a length past its end,
 * stops the worker. p is taken as an address: a pointer the parser set has
 * no bounds of its own, and http_protocol.data has a count of 0 until the
 * line is parsed.
 */
static u_char *__bidi_indexable
ngx_http_header_in_at(ngx_http_request_t *r, uintptr_t p)
{
    ngx_buf_t  *b;

    b = ngx_http_header_in(r);

    return b->start + (p - (uintptr_t) b->start);
}

#define ngx_http_in_header(r, p)  ngx_http_header_in_at(r, (uintptr_t) (p))


/*
 * The URI's bytes, from uri_start to uri_end. Not header_in's: HTTP/2 and
 * HTTP/3 (ngx_http_v2_parse_path, ngx_http_v3_parse_header) point uri_start
 * into a buffer of their own before they call ngx_http_process_request_uri.
 * Every parser sets uri_start..uri_end in one buffer, and args_start and
 * uri_ext inside it.
 */
__unsafe static u_char *__bidi_indexable
ngx_http_request_uri_bytes(ngx_http_request_t *r)
{
    return __unsafe_forge_bidi_indexable(u_char *, r->uri_start,
                                         ngx_http_offset(r->uri_end, r->uri_start));
}


static void
ngx_http_process_request_line(ngx_event_t *rev)
{
    ssize_t              n;
    ngx_int_t            rc, rv;
    ngx_str_t            host;
    in_port_t            port;
    ngx_connection_t    *c;
    ngx_http_request_t  *r;

    c = ngx_safe_event_connection(rev);
    r = ngx_http_connection_request(c);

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

        rc = ngx_http_parse_request_line(r, ngx_http_header_in(r));

        if (rc == NGX_OK) {

            /* the request line has been parsed successfully */

            ngx_safe_str_set(&r->request_line,
                             ngx_http_in_header(r, r->request_start),
                             ngx_http_offset(r->request_end, r->request_start));
            r->request_length = ngx_http_offset(ngx_http_header_in(r)->pos, r->request_start);

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "http request line: \"%V\"", &r->request_line);

            ngx_safe_str_set(&r->method_name, r->request_line.data,
                             ngx_http_offset(r->method_end, r->request_start) + 1);

            if (r->http_protocol.data) {
                ngx_safe_str_set(&r->http_protocol,
                                 ngx_http_in_header(r, r->http_protocol.data),
                                 ngx_http_offset(r->request_end,
                                                 r->http_protocol.data));
            }

            if (ngx_http_process_request_uri(r) != NGX_OK) {
                break;
            }

            if (r->schema_end) {
                ngx_safe_str_set(&r->schema,
                                 ngx_http_in_header(r, r->schema_start),
                                 ngx_http_offset(r->schema_end, r->schema_start));
            }

            if (r->host_end) {

                ngx_safe_str_set(&host, ngx_http_in_header(r, r->host_start),
                                 ngx_http_offset(r->host_end, r->host_start));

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

                r->headers_in.server = host;
                r->port = port;
            }

            if (r->http_version < NGX_HTTP_VERSION_10) {

                if (r->headers_in.server.len == 0
                    && ngx_http_set_virtual_server(r, &r->headers_in.server)
                       == NGX_ERROR)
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

            ngx_safe_event_set_handler(rev, ngx_http_process_request_headers);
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

        if (ngx_http_header_in(r)->pos == ngx_http_header_in(r)->end) {

            rv = ngx_http_alloc_large_header_buffer(r, 1);

            if (rv == NGX_ERROR) {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                break;
            }

            if (rv == NGX_DECLINED) {
                ngx_safe_str_set(&r->request_line,
                                 ngx_http_in_header(r, r->request_start),
                                 ngx_http_offset(ngx_http_header_in(r)->end, r->request_start));

                NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                             "client sent too long URI");
                ngx_http_finalize_request(r, NGX_HTTP_REQUEST_URI_TOO_LARGE);
                break;
            }
        }
    }

    ngx_http_run_posted_requests(c);
}


ngx_int_t
ngx_http_process_request_uri(ngx_http_request_t *r)
{
    u_char                    *uri, *p;
    size_t                     len, end;
    ngx_http_core_srv_conf_t  *cscf;

    uri = ngx_http_request_uri_bytes(r);
    end = ngx_http_offset(r->uri_end, r->uri_start);

    if (r->args_start) {
        len = ngx_http_offset(r->args_start, r->uri_start) - 1;
    } else {
        len = end;
    }

    if (r->complex_uri || r->quoted_uri || r->empty_path_in_uri) {

        if (r->empty_path_in_uri) {
            len++;
        }

        p = ngx_pnalloc(r->pool, len);
        if (p == NULL) {
            ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
            return NGX_ERROR;
        }

        ngx_safe_str_set(&r->uri, p, len);

        cscf = ngx_safe_http_core_srv_conf(r);

        if (ngx_http_parse_complex_uri(r, cscf->merge_slashes) != NGX_OK) {
            ngx_safe_str_shrink(&r->uri, 0);

            NGX_SAFE_LOG(NGX_LOG_INFO, ngx_safe_request_log(r), 0,
                         "client sent invalid request");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }

    } else {
        ngx_safe_str_set(&r->uri, uri, len);
    }

    ngx_safe_str_set(&r->unparsed_uri, uri, end);

    r->valid_unparsed_uri = r->empty_path_in_uri ? 0 : 1;

    if (r->uri_ext) {
        if (r->args_start) {
            len = ngx_http_offset(r->args_start, r->uri_ext) - 1;
        } else {
            len = ngx_http_offset(r->uri_end, r->uri_ext);
        }

        ngx_safe_str_set(&r->exten,
                         uri + ngx_http_offset(r->uri_ext, r->uri_start), len);
    }

    if (r->args_start && (uintptr_t) r->uri_end > (uintptr_t) r->args_start) {
        ngx_safe_str_set(&r->args,
                         uri + ngx_http_offset(r->args_start, r->uri_start),
                         ngx_http_offset(r->uri_end, r->args_start));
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
                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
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


/*
 * headers_in_hash maps the lowercase name of each ngx_http_headers_in entry
 * to the entry (ngx_http_init_headers_in_hash); an entry's handler is one of
 * this file's, called as nginx does
 */
__unsafe static ngx_int_t
ngx_http_header_in_handler(ngx_http_core_main_conf_t *cmcf,
    ngx_http_request_t *r, ngx_table_elt_t *h,
    u_char *__counted_by(len) lowcase, size_t len)
{
    ngx_http_header_t  *__single hh;

    hh = ngx_hash_find(&cmcf->headers_in_hash, h->hash, lowcase, len);

    if (hh && hh->handler(r, h, hh->offset) != NGX_OK) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static void
ngx_http_process_request_headers(ngx_event_t *rev)
{
    u_char                     *p, *lowcase;
    size_t                      len;
    ssize_t                     n;
    ngx_int_t                   rc, rv;
    ngx_buf_t                  *b;
    ngx_table_elt_t            *h;
    ngx_connection_t           *c;
    ngx_http_request_t         *r;
    ngx_http_core_srv_conf_t   *cscf;
    ngx_http_core_main_conf_t  *cmcf;

    c = ngx_safe_event_connection(rev);
    r = ngx_http_connection_request(c);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, rev->log, 0,
                   "http process request header line");

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
        c->timedout = 1;
        ngx_http_close_request(r, NGX_HTTP_REQUEST_TIME_OUT);
        return;
    }

    cmcf = ngx_safe_http_core_main_conf(r);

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
                    p = ngx_http_in_header(r, r->header_name_start);
                    len = ngx_http_offset(b->end, r->header_name_start);

                    if (len > NGX_MAX_ERROR_STR - 300) {
                        len = NGX_MAX_ERROR_STR - 300;
                    }

                    NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                                 "client sent too long header line: \"%*s...\"",
                                 NGX_SAFE_BYTES(p, len));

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
        cscf = ngx_safe_http_core_srv_conf(r);

        rc = ngx_http_parse_header_line(r, ngx_http_header_in(r),
                                        cscf->underscores_in_headers);

        if (rc == NGX_OK) {

            r->request_length += ngx_http_offset(ngx_http_header_in(r)->pos,
                                 r->header_name_start);

            if (r->invalid_header && cscf->ignore_invalid_headers) {

                /* there was error while a header line parsing */

                NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                             "client sent invalid header line: \"%*s\"",
                             NGX_SAFE_BYTES(
                                 ngx_http_in_header(r, r->header_name_start),
                                 ngx_http_offset(r->header_end, r->header_name_start)));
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

            h = ngx_http_header_list_push(&r->headers_in.headers);
            if (h == NULL) {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                break;
            }

            h->hash = r->header_hash;

            /*
             * the name and the value are cut in place with a NUL, over the
             * ':' and the CR or LF after them, both in header_in
             */

            len = ngx_http_offset(r->header_name_end, r->header_name_start);
            p = ngx_http_in_header(r, r->header_name_start);
            p[len] = '\0';
            ngx_safe_str_set(&h->key, p, len);

            len = ngx_http_offset(r->header_end, r->header_start);
            p = ngx_http_in_header(r, r->header_start);
            p[len] = '\0';
            ngx_safe_str_set(&h->value, p, len);

            lowcase = ngx_pnalloc(r->pool, h->key.len);
            if (lowcase == NULL) {
                ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                break;
            }

            if (h->key.len == r->lowcase_index) {
                ngx_memcpy(lowcase, r->lowcase_header, h->key.len);

            } else {
                ngx_strlow(lowcase, h->key.data, h->key.len);
            }

            h->lowcase_key = lowcase;

            if (ngx_http_header_in_handler(cmcf, r, h, lowcase, h->key.len)
                != NGX_OK)
            {
                break;
            }

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http header: \"%V: %V\"",
                           &h->key, &h->value);

            continue;
        }

        if (rc == NGX_HTTP_PARSE_HEADER_DONE) {

            /* a whole header has been parsed successfully */

            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http header done");

            r->request_length += ngx_http_offset(ngx_http_header_in(r)->pos,
                                 r->header_name_start);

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

        len = ngx_http_offset(r->header_end, r->header_name_start);
        p = ngx_http_in_header(r, r->header_name_start);

        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                     "client sent invalid header line: \"%*s\\x%02xd...\"",
                     NGX_SAFE_BYTES(p, len), NGX_SAFE_CINT(p[len]));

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
    ngx_http_core_srv_conf_t  *cscf;

    c = r->connection;
    rev = c->read;
    b = ngx_http_header_in(r);

    n = b->last - b->pos;

    if (n > 0) {
        return n;
    }

    if (rev->ready) {
        n = ngx_safe_connection_recv(c, b->start + (b->last - b->start),
                                     b->end - b->last);
    } else {
        n = NGX_AGAIN;
    }

    if (n == NGX_AGAIN) {
        if (!rev->timer_set) {
            cscf = ngx_safe_http_core_srv_conf(r);
            ngx_safe_add_timer(rev, cscf->client_header_timeout);
        }

        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_http_close_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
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


/* the buffer the request reads its header into next: a block of the
   connection's pool, which outlives the request */
__unsafe static void
ngx_http_set_header_in(ngx_http_request_t *r, ngx_buf_t *b)
{
    r->header_in = b;
}


/*
 * Where a parser position of the old buffer is in the new one: the same
 * offset from the start of the copy, as an address. Positions the parser has
 * not set for this line are stale (left from the line before, or a buffer
 * before) and move to anywhere, as in nginx; they are _Unchecked, and
 * ngx_http_in_header bounds a position by r->header_in before its bytes are
 * read, so a stale one is refused there and never followed here.
 */
__unsafe static u_char *_Nullable
ngx_http_header_moved(u_char *new, uintptr_t p, uintptr_t old)
{
    if (p == 0) {
        return NULL;
    }

    return __unsafe_forge_single(u_char *, (uintptr_t) new + (p - old));
}


/*
 * The large header buffers and their links are blocks of the connection's
 * pool, kept on hc->busy and hc->free (hc is a block of it too). The checker
 * cannot tie hc, reached through r->http_connection, to that pool, so the
 * three list functions below are __unsafe; what they store is a block of
 * pool, as each link and buffer comes from pool's allocators.
 */

/*
 * A large header buffer: a free one, or a new one while fewer than
 * large_client_header_buffers' number are busy; it goes first on hc->busy.
 * Null with *rc NGX_DECLINED when they are all busy, NGX_ERROR when one
 * cannot be allocated.
 */
__unsafe static ngx_buf_t *_Nullable
ngx_http_large_header_buffer(ngx_pool_t *pool,
    ngx_http_connection_t *hc,
    ngx_http_core_srv_conf_t *cscf, ngx_int_t *rc)
{
    ngx_buf_t    *b;
    ngx_chain_t  *cl;

    *rc = NGX_ERROR;

    if (hc->free) {
        cl = hc->free;
        hc->free = cl->next;

        b = cl->buf;

        if (b == NULL) {
            return NULL;
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, ngx_safe_pool_log(pool), 0,
                       "http large header free: %p %uz",
                       b->pos, b->end - b->last);

    } else if (hc->nbusy < (ngx_int_t) cscf->large_client_header_buffers.num) {

        b = ngx_create_temp_buf(pool, cscf->large_client_header_buffers.size);
        if (b == NULL) {
            return NULL;
        }

        cl = ngx_alloc_chain_link(pool);
        if (cl == NULL) {
            return NULL;
        }

        cl->buf = b;

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, ngx_safe_pool_log(pool), 0,
                       "http large header alloc: %p %uz",
                       b->pos, b->end - b->last);

    } else {
        *rc = NGX_DECLINED;
        return NULL;
    }

    cl->next = hc->busy;
    hc->busy = cl;
    hc->nbusy++;

    return b;
}


static ngx_int_t
ngx_http_alloc_large_header_buffer(ngx_http_request_t *r,
    ngx_uint_t request_line)
{
    u_char                    *old, *new;
    size_t                     size;
    uintptr_t                  from;
    ngx_int_t                  rc;
    ngx_buf_t                 *b, *hb;
    ngx_pool_t                *pool;
    ngx_http_connection_t     *hc;
    ngx_http_core_srv_conf_t  *cscf;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http alloc large header buffer");

    hb = ngx_http_header_in(r);

    if (request_line && r->state == 0) {

        /* the client fills up the buffer with "\r\n" */

        ngx_safe_buf_set_data(hb, 0, 0);

        return NGX_OK;
    }

    from = request_line ? (uintptr_t) r->request_start
                        : (uintptr_t) r->header_name_start;

    cscf = ngx_safe_http_core_srv_conf(r);

    if (r->state != 0
        && (size_t) ((uintptr_t) hb->pos - from)
                                     >= cscf->large_client_header_buffers.size)
    {
        return NGX_DECLINED;
    }

    pool = r->connection->pool;
    hc = r->http_connection;

    b = ngx_http_large_header_buffer(pool, hc, cscf, &rc);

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

    size = (uintptr_t) hb->pos - from;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http large header copy: %uz", size);

    if (size > (size_t) (b->end - b->start)) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, ngx_safe_request_log(r), 0,
                     "too large header to copy");
        return NGX_ERROR;
    }

    old = ngx_http_header_in_at(r, from);
    new = b->start;

    ngx_memcpy(new, old, size);

    ngx_safe_buf_set_data(b, size, size);

    if (request_line) {
        r->request_start = new;
        r->request_end = ngx_http_header_moved(new, (uintptr_t) r->request_end, from);
        r->method_end = ngx_http_header_moved(new, (uintptr_t) r->method_end, from);
        r->uri_start = ngx_http_header_moved(new, (uintptr_t) r->uri_start, from);
        r->uri_end = ngx_http_header_moved(new, (uintptr_t) r->uri_end, from);

        if (r->schema_start) {
            r->schema_start = ngx_http_header_moved(new, (uintptr_t) r->schema_start, from);
            r->schema_end = ngx_http_header_moved(new, (uintptr_t) r->schema_end, from);
        }

        if (r->host_start) {
            r->host_start = ngx_http_header_moved(new, (uintptr_t) r->host_start, from);
            r->host_end = ngx_http_header_moved(new, (uintptr_t) r->host_end, from);
        }

        r->uri_ext = ngx_http_header_moved(new, (uintptr_t) r->uri_ext, from);
        r->args_start = ngx_http_header_moved(new, (uintptr_t) r->args_start, from);

        if (r->http_protocol.data) {
            /* the parser sets only data; its len is set once it is done */
            ngx_safe_str_set(&r->http_protocol,
                             new + ngx_http_offset(r->http_protocol.data,
                                                   from),
                             0);
        }

    } else {
        r->header_name_start = new;
        r->header_name_end = ngx_http_header_moved(new, (uintptr_t) r->header_name_end, from);
        r->header_start = ngx_http_header_moved(new, (uintptr_t) r->header_start, from);
        r->header_end = ngx_http_header_moved(new, (uintptr_t) r->header_end, from);
    }

    ngx_http_set_header_in(r, b);

    return NGX_OK;
}


/*
 * h after last: both are elements of r->headers_in.headers, in r's pool,
 * which the checker cannot tell from a header handler's parameters
 */
__unsafe static void
ngx_http_header_link(ngx_table_elt_t *last, ngx_table_elt_t *h)
{
    last->next = h;
}


static ngx_int_t
ngx_http_process_header_line(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    ngx_table_elt_t  *last;

    /* h goes last on the list of the headers of its name */

    last = ngx_http_headers_in_at(&r->headers_in, offset);

    if (last == NULL) {
        ngx_http_headers_in_at_set(&r->headers_in, offset, h);

    } else {
        while (last->next) { last = last->next; }

        ngx_http_header_link(last, h);
    }

    h->next = NULL;

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_unique_header_line(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    ngx_table_elt_t  *prev;

    prev = ngx_http_headers_in_at(&r->headers_in, offset);

    if (prev == NULL) {
        ngx_http_headers_in_at_set(&r->headers_in, offset, h);
        h->next = NULL;
        return NGX_OK;
    }

    NGX_SAFE_LOG(NGX_LOG_INFO, ngx_safe_request_log(r), 0,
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
        NGX_SAFE_LOG(NGX_LOG_INFO, ngx_safe_request_log(r), 0,
                     "client sent duplicate host header: \"%V: %V\", "
                     "previous value: \"%V: %V\"",
                     NGX_SAFE_STR(&h->key), NGX_SAFE_STR(&h->value),
                     NGX_SAFE_STR(&prev->key), NGX_SAFE_STR(&prev->value));
        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return NGX_ERROR;
    }

    ngx_http_headers_in_at_set(&r->headers_in, offset, h);
    h->next = NULL;

    host = h->value;

    rc = ngx_http_validate_host(&host, &port, r->pool, 0);

    if (rc == NGX_DECLINED) {
        NGX_SAFE_LOG(NGX_LOG_INFO, ngx_safe_request_log(r), 0,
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

    r->headers_in.server = host;
    r->port = port;

    return NGX_OK;
}


/*
 * Whether the n bytes of text are in the len bytes at s, compared as
 * ngx_strstrn or (caseless) ngx_strcasestrn do. Those read s up to its NUL,
 * which the header parser puts right after a value it accepts (it refuses
 * a NUL inside one), so reading len bytes finds the same.
 */
static ngx_int_t
ngx_http_find_text(u_char *__counted_by(len) s, size_t len,
    const char *__counted_by(n) text, size_t n, ngx_uint_t caseless)
{
    u_char  c1, c2;
    size_t  i, j;

    for (i = 0; n <= len && i <= len - n; i++) {

        for (j = 0; j < n; j++) {
            c1 = s[i + j];
            c2 = (u_char) text[j];

            if (caseless) {
                c1 = (c1 >= 'A' && c1 <= 'Z') ? (c1 | 0x20) : c1;
                c2 = (c2 >= 'A' && c2 <= 'Z') ? (c2 | 0x20) : c2;
            }

            if (c1 != c2) {
                break;
            }
        }

        if (j == n) {
            return (ngx_int_t) i;
        }
    }

    return -1;
}

/* text is a string literal: its NUL is not compared */
#define ngx_http_find(s, len, text, caseless)                                 \
    ngx_http_find_text(s, len, text, sizeof(text) - 1, caseless)


static ngx_int_t
ngx_http_process_connection(ngx_http_request_t *r, ngx_table_elt_t *h,
    ngx_uint_t offset)
{
    if (ngx_http_process_header_line(r, h, offset) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_find(h->value.data, h->value.len, "close", 1) >= 0) {
        r->headers_in.connection_type = NGX_HTTP_CONNECTION_CLOSE;

    } else if (ngx_http_find(h->value.data, h->value.len, "keep-alive", 1)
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
        NGX_SAFE_LOG(NGX_LOG_INFO, ngx_safe_request_log(r), 0,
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
    u_char     *ua;
    size_t      len;
    ngx_int_t   msie;

    if (ngx_http_process_header_line(r, h, offset) != NGX_OK) {
        return NGX_ERROR;
    }

    /* check some widespread browsers while the header is in CPU cache */

    ua = h->value.data;
    len = h->value.len;

    msie = ngx_http_find(ua, len, "MSIE ", 0);

    if (msie >= 0 && (size_t) msie + 7 < len) {

        r->headers_in.msie = 1;

        if (ua[msie + 6] == '.') {

            switch (ua[msie + 5]) {
            case '4':
            case '5':
                r->headers_in.msie6 = 1;
                break;
            case '6':
                if (ngx_http_find(ua + msie + 8, len - msie - 8, "SV1", 0)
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

    if (ngx_http_find(ua, len, "Opera", 0) >= 0) {
        r->headers_in.opera = 1;
        r->headers_in.msie = 0;
        r->headers_in.msie6 = 0;
    }

    if (!r->headers_in.msie && !r->headers_in.opera) {

        if (ngx_http_find(ua, len, "Gecko/", 0) >= 0) {
            r->headers_in.gecko = 1;

        } else if (ngx_http_find(ua, len, "Chrome/", 0) >= 0) {
            r->headers_in.chrome = 1;

        } else if (ngx_http_find(ua, len, "Safari/", 0) >= 0
                   && ngx_http_find(ua, len, "Mac OS X", 0) >= 0)
        {
            r->headers_in.safari = 1;

        } else if (ngx_http_find(ua, len, "Konqueror", 0) >= 0) {
            r->headers_in.konqueror = 1;
        }
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_process_request_header(ngx_http_request_t *r)
{
    ngx_log_t                 *log;
    ngx_table_elt_t           *h;
    ngx_http_core_srv_conf_t  *cscf;

    log = ngx_safe_request_log(r);

    if (r->headers_in.server.len == 0
        && ngx_http_set_virtual_server(r, &r->headers_in.server)
           == NGX_ERROR)
    {
        return NGX_ERROR;
    }

    if (r->headers_in.host == NULL && r->http_version > NGX_HTTP_VERSION_10) {
        NGX_SAFE_LOG(NGX_LOG_INFO, log, 0,
                   "client sent HTTP/1.1 request without \"Host\" header");
        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return NGX_ERROR;
    }

    h = r->headers_in.content_length;

    if (h) {
        r->headers_in.content_length_n = ngx_atoof(h->value.data,
                                                   h->value.len);

        if (r->headers_in.content_length_n == NGX_ERROR) {
            NGX_SAFE_LOG(NGX_LOG_INFO, log, 0,
                         "client sent invalid \"Content-Length\" header");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }
    }

    h = r->headers_in.transfer_encoding;

    if (h) {
        if (r->http_version < NGX_HTTP_VERSION_11) {
            NGX_SAFE_LOG(NGX_LOG_INFO, log, 0,
                         "client sent HTTP/1.0 request with "
                         "\"Transfer-Encoding\" header");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }

        if (h->value.len == 7
            && ngx_http_find(h->value.data, h->value.len, "chunked", 1) == 0)
        {
            if (r->headers_in.content_length) {
                NGX_SAFE_LOG(NGX_LOG_INFO, log, 0,
                             "client sent \"Content-Length\" and "
                             "\"Transfer-Encoding\" headers "
                             "at the same time");
                ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
                return NGX_ERROR;
            }

            r->headers_in.chunked = 1;

        } else {
            NGX_SAFE_LOG(NGX_LOG_INFO, log, 0,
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

    cscf = ngx_safe_http_core_srv_conf(r);

    if (r->method == NGX_HTTP_CONNECT) {
        if (r->http_version != NGX_HTTP_VERSION_11 || !cscf->allow_connect) {
            NGX_SAFE_LOG(NGX_LOG_INFO, log, 0, "client sent CONNECT method");
            ngx_http_finalize_request(r, NGX_HTTP_NOT_ALLOWED);
            return NGX_ERROR;
        }

        if (r->headers_in.content_length_n > 0 || r->headers_in.chunked) {
            NGX_SAFE_LOG(NGX_LOG_INFO, log, 0,
                         "client sent CONNECT request with body");
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return NGX_ERROR;
        }
    }

    if (r->method == NGX_HTTP_TRACE) {
        NGX_SAFE_LOG(NGX_LOG_INFO, log, 0, "client sent TRACE method");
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
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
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
                    ngx_log_error(NGX_LOG_INFO, c->log, 0,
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

    ngx_safe_event_set_handler(c->read, ngx_http_request_handler);
    ngx_safe_event_set_handler(c->write, ngx_http_request_handler);
    ngx_safe_http_set_read_event_handler(r, ngx_http_block_reading_handler);

    if (ngx_http_read_early_body(r) != NGX_OK) {
        return;
    }

    ngx_http_handler(r);
}


/* the server's client_body_early_read predicates, an array of complex values */
__unsafe static ngx_int_t
ngx_http_test_early_read(ngx_http_request_t *r, ngx_http_core_srv_conf_t *cscf)
{
    return ngx_http_test_predicates(r, cscf->client_body_early_read);
}


/*
 * ngx_http_handler as the body's post handler: a function of nginx's headers
 * is passed where a function pointer of nginx's type is taken, which checked
 * code cannot pass
 */
__unsafe static ngx_int_t
ngx_http_read_body_early(ngx_http_request_t *r)
{
    return ngx_http_read_client_request_body(r, ngx_http_handler);
}


static ngx_int_t
ngx_http_read_early_body(ngx_http_request_t *r)
{
    ngx_int_t                  rc;
    ngx_http_core_loc_conf_t  *clcf;
    ngx_http_core_srv_conf_t  *cscf;

    cscf = ngx_safe_http_core_srv_conf(r);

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

    clcf = ngx_safe_http_core_loc_conf(r);

    if (r->headers_in.content_length_n != -1
        && !r->discard_body
        && clcf->client_max_body_size
        && clcf->client_max_body_size < r->headers_in.content_length_n)
    {
        NGX_SAFE_LOG(NGX_LOG_ERR, ngx_safe_request_log(r), 0,
                     "client intended to send too large body: %O bytes",
                     NGX_SAFE_OFF(r->headers_in.content_length_n));

        r->expect_tested = 1;
        (void) ngx_http_discard_request_body(r);
        ngx_http_finalize_request(r, NGX_HTTP_REQUEST_ENTITY_TOO_LARGE);
        return NGX_DONE;
    }

    rc = ngx_http_read_body_early(r);

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_finalize_request(r, rc);
        return NGX_DONE;
    }

    ngx_http_finalize_request(r, NGX_DONE);

    return NGX_DONE;
}


ngx_int_t
ngx_http_validate_host(ngx_str_t *host, in_port_t *_Nullable portp,
    ngx_pool_t *pool,
    ngx_uint_t alloc)
{
    u_char     *h, ch;
    u_char     *p;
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
        p = ngx_pnalloc(pool, host_len);
        if (p == NULL) {
            return NGX_ERROR;
        }

        ngx_strlow(p, h, host_len);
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
    ngx_http_core_loc_conf_t  *clcf;
    ngx_http_core_srv_conf_t  *_Nullable cscf;
    ngx_http_found_server_t    found;

    cscf = NULL;
    found.cscf = NULL;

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

    rc = ngx_http_find_virtual_server(r->connection,
                                      hc->addr_conf->virtual_names,
                                      host, r, &found);

    cscf = found.cscf;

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
            ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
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

    ngx_http_request_set_server(r, ngx_http_server_ctx(cscf));

    clcf = ngx_safe_http_core_loc_conf(r);

    ngx_http_set_connection_log(r->connection, clcf);

    return NGX_OK;
}


/* a combined hash of server names whose values are their servers' confs
   (ngx_http_server_names) */
__unsafe static ngx_http_core_srv_conf_t *_Static _Nullable
ngx_http_server_name_find(ngx_http_virtual_names_t *virtual_names,
    ngx_str_t *host)
{
    return ngx_hash_find_combined(&virtual_names->names,
                                  ngx_hash_key(host->data, host->len),
                                  host->data, host->len);
}


static ngx_int_t
ngx_http_find_virtual_server(ngx_connection_t *c,
    ngx_http_virtual_names_t *virtual_names, ngx_str_t *host,
    ngx_http_request_t *r, ngx_http_found_server_t *found)
{
    ngx_http_core_srv_conf_t  *_Static cscf;

    if (virtual_names == NULL) {
        return NGX_DECLINED;
    }

    cscf = ngx_http_server_name_find(virtual_names, host);

    if (cscf) {
        found->cscf = cscf;
        return NGX_OK;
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

                    found->cscf = sn[i].server;
                    return NGX_OK;
                }

                ngx_log_error(NGX_LOG_ALERT, c->log, 0,
                              ngx_regex_exec_n " failed: %i "
                              "on \"%V\" using \"%V\"",
                              n, host, &sn[i].regex->name);

                return NGX_ERROR;
            }

            return NGX_DECLINED;
        }

#endif /* NGX_HTTP_SSL && defined SSL_CTRL_SET_TLSEXT_HOSTNAME */

        for (i = 0; i < virtual_names->nregex; i++) {

            n = ngx_http_regex_exec(r, sn[i].regex, host);

            if (n == NGX_DECLINED) {
                continue;
            }

            if (n == NGX_OK) {
                found->cscf = sn[i].server;
                return NGX_OK;
            }

            return NGX_ERROR;
        }
    }

#endif /* NGX_PCRE */

    return NGX_DECLINED;
}


/* the subrequest's post handler, given the data its creator set with it */
__unsafe static ngx_int_t
ngx_http_post_subrequest_run(ngx_http_request_t *r,
    ngx_http_post_subrequest_t *ps, ngx_int_t rc)
{
    return ps->handler(r, ps->data, rc);
}


/* a cleanup's handler, given the data it was added with */
__unsafe static void
ngx_http_cleanup_run(ngx_http_cleanup_t *cln)
{
    cln->handler(cln->data);
}


/*
 * The posted request that ngx_http_terminate_request queues r with. It is
 * kept over r's request line parser pointers (ngx_http_ephemeral_t), which
 * nothing reads once a request is being terminated.
 */
__unsafe static ngx_http_posted_request_t *
ngx_http_terminal_posted_request(ngx_http_request_t *r)
{
    ngx_http_ephemeral_t  *e;

    /* ngx_http_ephemeral's &r->uri_start has the bounds of one pointer */
    e = __unsafe_forge_single(ngx_http_ephemeral_t *, ngx_http_ephemeral(r));

    return &e->terminal_posted_request;
}


/* a subrequest's parent; only a main request has none */
static ngx_http_request_t *
ngx_http_parent(ngx_http_request_t *r)
{
    ngx_http_request_t  *pr;

    pr = r->parent;

    if (pr == NULL) {
        ngx_abort();
    }

    return pr;
}


static void
ngx_http_request_handler(ngx_event_t *ev)
{
    ngx_connection_t    *c;
    ngx_http_request_t  *r;

    c = ngx_safe_event_connection(ev);
    r = ngx_http_connection_request(c);

    ngx_http_log_ctx(c->log)->current_request = r;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http run request: \"%V?%V\"", &r->uri, &r->args);

    if (c->close) {
        r->main->count++;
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


void
ngx_http_run_posted_requests(ngx_connection_t *c)
{
    ngx_http_request_t         *r;
    ngx_http_posted_request_t  *pr;

    for ( ;; ) {

        if (c->destroyed) {
            return;
        }

        r = ngx_http_connection_request(c);
        pr = ngx_http_posted_request_pop(r->main);

        if (pr == NULL) {
            return;
        }

        r = pr->request;

        ngx_http_log_ctx(c->log)->current_request = r;

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "http posted request: \"%V?%V\"", &r->uri, &r->args);

        ngx_safe_http_write_event(r);
    }
}


/*
 * The posted requests of a main request: blocks of its pool (which its
 * subrequests share) or a request's own terminal_posted_request, kept in it.
 * The checker cannot tell that pr, a parameter, is in r's pool, so the list
 * is changed in these two.
 */
static ngx_http_posted_request_t *_Nullable
ngx_http_posted_request_pop(ngx_http_request_t *mr)
{
    ngx_http_posted_request_t  *pr;

    pr = mr->posted_requests;

    if (pr) {
        mr->posted_requests = pr->next;
    }

    return pr;
}


/* pr goes after last, or first when there is no last */
__unsafe static void
ngx_http_post_request_link(ngx_http_request_t *r,
    ngx_http_posted_request_t *pr, ngx_http_posted_request_t *_Nullable last)
{
    pr->request = r;
    pr->next = NULL;

    if (last) {
        last->next = pr;

    } else {
        r->main->posted_requests = pr;
    }
}


ngx_int_t
ngx_http_post_request(ngx_http_request_t *r,
    ngx_http_posted_request_t *_Nullable pr)
{
    ngx_http_posted_request_t  *p, *last;
    ngx_http_posted_request_t  *np;

    last = NULL;

    for (p = r->main->posted_requests; p; p = p->next) {
        if (p->request == r) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                           "http request already posted");
            return NGX_OK;
        }

        last = p;
    }

    if (pr) {
        ngx_http_post_request_link(r, pr, last);
        return NGX_OK;
    }

    np = ngx_palloc(r->pool, sizeof(ngx_http_posted_request_t));
    if (np == NULL) {
        return NGX_ERROR;
    }

    ngx_http_post_request_link(r, np, last);

    return NGX_OK;
}


/*
 * r leaves pr's postponed list if it is first on it; the list is blocks of
 * the main request's pool, which pr shares, as the checker cannot tell
 */
static void
ngx_http_postponed_remove(ngx_http_request_t *pr, ngx_http_request_t *r)
{
    ngx_http_postponed_request_t  *pp;

    pp = pr->postponed;

    if (pp && pp->request == r) {
        pr->postponed = pp->next;
    }
}


void
ngx_http_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_connection_t          *c;
    ngx_http_request_t        *pr;
    ngx_http_post_subrequest_t    *ps;
    ngx_http_core_loc_conf_t  *clcf;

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
        ngx_safe_http_set_write_event_handler(r, ngx_http_run_phases_handler);
        ngx_http_core_run_phases(r);
        return;
    }

    ps = r->post_subrequest;

    if (r != r->main && ps) {
        rc = ngx_http_post_subrequest_run(r, ps, rc);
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

        ngx_safe_event_set_handler(c->read, ngx_http_request_handler);
        ngx_safe_event_set_handler(c->write, ngx_http_request_handler);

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

        pr = ngx_http_parent(r);

        if (r == ngx_http_connection_request(c) || r->background) {

            if (!r->logged) {

                clcf = ngx_safe_http_core_loc_conf(r);

                if (clcf->log_subrequest) {
                    ngx_http_log_request(r);
                }

                r->logged = 1;

            } else {
                NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                             "subrequest: \"%V?%V\" logged again",
                             NGX_SAFE_STR(&r->uri), NGX_SAFE_STR(&r->args));
            }

            r->done = 1;

            if (r->background) {
                ngx_http_finalize_connection(r);
                return;
            }

            r->main->count--;

            ngx_safe_http_set_write_event_handler(r,
                                        ngx_http_request_empty_event_handler);

            ngx_http_postponed_remove(pr, r);

            ngx_http_connection_request_set(c, pr);

        } else {

            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "http finalize non-active request: \"%V?%V\"",
                           &r->uri, &r->args);

            ngx_safe_http_set_write_event_handler(r,
                                                  ngx_http_request_finalizer);

            if (r->waited) {
                r->done = 1;
            }
        }

        if (ngx_http_post_request(pr, NULL) != NGX_OK) {
            r->main->count++;
            ngx_http_terminate_request(r, 0);
            return;
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "http wake parent request: \"%V?%V\"",
                       &pr->uri, &pr->args);

        return;
    }

    if (r->buffered || c->buffered || r->postponed) {

        if (ngx_http_set_write_handler(r) != NGX_OK) {
            ngx_http_terminate_request(r, 0);
        }

        return;
    }

    if (r != ngx_http_connection_request(c)) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                     "http finalize non-active request: \"%V?%V\"",
                     NGX_SAFE_STR(&r->uri), NGX_SAFE_STR(&r->args));
        return;
    }

    r->done = 1;

    ngx_safe_http_set_read_event_handler(r, ngx_http_block_reading_handler);
    ngx_safe_http_set_write_event_handler(r,
                                        ngx_http_request_empty_event_handler);

    if (!r->post_action) {
        r->request_complete = 1;
    }

    if (ngx_http_post_action(r) == NGX_OK) {
        return;
    }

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
    ngx_http_cleanup_t    *cln;
    ngx_http_request_t    *mr;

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
        if (cln->handler) {
            ngx_http_cleanup_run(cln);
        }

        cln = cln->next;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http terminate cleanup count:%d blk:%d",
                   mr->count, mr->blocked);

    if (ngx_safe_http_has_write_event_handler(mr)) {

        if (mr->blocked) {
            r = ngx_http_connection_request(r->connection);

            r->connection->error = 1;
            ngx_safe_http_set_write_event_handler(r,
                                                  ngx_http_request_finalizer);

            return;
        }

        mr->posted_requests = NULL;
        ngx_safe_http_set_write_event_handler(mr, ngx_http_terminate_handler);
        (void) ngx_http_post_request(mr,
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
    ngx_buf_t                 *b;
    ngx_http_core_loc_conf_t  *clcf;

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

    clcf = ngx_safe_http_core_loc_conf(r);

    if (r->main->count != 1) {

        if (r == r->main && r->discard_body) {
            ngx_safe_http_set_read_event_handler(r,
                                            ngx_http_discarded_body_handler);
            ngx_safe_add_timer(r->connection->read, clcf->lingering_timeout);

            if (r->lingering_time == 0) {
                r->lingering_time = ngx_safe_timeofday().sec
                                      + (time_t) (clcf->lingering_time / 1000);
            }
        }

        ngx_http_close_request(r, 0);
        return;
    }

    r = r->main;

    if (r->connection->read->eof) {
        ngx_http_close_request(r, 0);
        return;
    }

    if (r->reading_body) {
        r->keepalive = 0;
        r->lingering_close = 1;
    }

    if (r->keepalive
        && clcf->keepalive_min_timeout > 0)
    {
        ngx_http_set_keepalive(r);
        return;
    }

    if (!ngx_safe_worker_exiting()
         && r->keepalive
         && clcf->keepalive_timeout > 0)
    {
        ngx_http_set_keepalive(r);
        return;
    }

    b = ngx_http_header_in(r);

    if (clcf->lingering_close == NGX_HTTP_LINGERING_ALWAYS
        || (clcf->lingering_close == NGX_HTTP_LINGERING_ON
            && (r->lingering_close
                || b->pos < b->last
                || r->connection->read->ready
                || r->connection->pipeline)))
    {
        ngx_http_set_lingering_close(r->connection);
        return;
    }

    ngx_http_close_request(r, 0);
}


static ngx_int_t
ngx_http_set_write_handler(ngx_http_request_t *r)
{
    ngx_event_t               *wev;
    ngx_http_core_loc_conf_t  *clcf;

    r->http_state = NGX_HTTP_WRITING_REQUEST_STATE;

    if (r == r->main && r->discard_body) {
        ngx_safe_http_set_read_event_handler(r,
                                            ngx_http_discarded_body_handler);

    } else {
        ngx_safe_http_set_read_event_handler(r, ngx_http_test_reading_handler);
    }

    ngx_safe_http_set_write_event_handler(r, ngx_http_writer);

    wev = r->connection->write;

    if (wev->ready && wev->delayed) {
        return NGX_OK;
    }

    clcf = ngx_safe_http_core_loc_conf(r);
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
    ngx_http_core_loc_conf_t  *clcf;

    c = r->connection;
    wev = c->write;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, wev->log, 0,
                   "http writer handler: \"%V?%V\"", &r->uri, &r->args);

    clcf = ngx_safe_http_core_loc_conf(r->main);

    if (wev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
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

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http writer output filter: %i, \"%V?%V\"",
                   rc, &r->uri, &r->args);

    if (rc == NGX_ERROR) {
        ngx_http_finalize_request(r, rc);
        return;
    }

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

    ngx_safe_http_set_write_event_handler(r,
                                        ngx_http_request_empty_event_handler);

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


/* set once at startup from the tcp_nodelay and tcp_nopush support */
static ngx_uint_t
ngx_http_tcp_nodelay_and_tcp_nopush(void)
{
    __unsafe {
        return ngx_tcp_nodelay_and_tcp_nopush;
    }
}


/*
 * Between a request and the pipelined one read into b, a large header
 * buffer: the other busy buffers go on hc->free, empty, and b alone stays
 * busy. b is a block of pool, the connection's.
 */
__unsafe static ngx_int_t
ngx_http_large_header_buffers_keep(ngx_connection_t *c, ngx_pool_t *pool,
    ngx_http_connection_t *hc,
    ngx_buf_t *b)
{
    ngx_buf_t    *f;
    ngx_chain_t  *cl, *ln;

    for (cl = hc->busy; cl; /* void */) {
        ln = cl;
        cl = cl->next;

        if (ln->buf == b) {
            ngx_http_chain_link_free(c, ln);
            continue;
        }

        f = ln->buf;

        if (f) {
            ngx_safe_buf_set_data(f, 0, 0);
        }

        ln->next = hc->free;
        hc->free = ln;
    }

    cl = ngx_alloc_chain_link(pool);
    if (cl == NULL) {
        return NGX_ERROR;
    }

    cl->buf = b;
    cl->next = NULL;

    hc->busy = cl;
    hc->nbusy = 1;

    return NGX_OK;
}


/* an idle connection keeps no large header buffer */
static void
ngx_http_large_header_buffers_free(ngx_connection_t *c,
    ngx_http_connection_t *hc)
{
    ngx_chain_t  *cl, *ln;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "hc free: %p",
                   hc->free);

    if (hc->free) {
        for (cl = hc->free; cl; /* void */) {
            ln = cl;
            cl = cl->next;
            ngx_http_large_buffer_free(c, ln);
        }

        hc->free = NULL;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0, "hc busy: %p %i",
                   hc->busy, hc->nbusy);

    if (hc->busy) {
        for (cl = hc->busy; cl; /* void */) {
            ln = cl;
            cl = cl->next;
            ngx_http_large_buffer_free(c, ln);
        }

        hc->busy = NULL;
        hc->nbusy = 0;
    }
}


static void
ngx_http_set_keepalive(ngx_http_request_t *r)
{
    int                        tcp_nodelay;
    ngx_buf_t                 *b;
    ngx_event_t               *rev, *wev;
    ngx_connection_t          *c;
    ngx_http_connection_t     *hc;
    ngx_http_core_loc_conf_t  *clcf;

    c = r->connection;
    rev = c->read;

    clcf = ngx_safe_http_core_loc_conf(r);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "set http keepalive handler");

    ngx_safe_log_set_action(c->log, "closing request");

    hc = r->http_connection;
    b = ngx_http_header_in(r);

    if (b->pos < b->last) {

        /* the pipelined request */

        if (b != c->buffer) {

            /*
             * If the large header buffers were allocated while the previous
             * request processing then we do not use c->buffer for
             * the pipelined request (see ngx_http_create_request()).
             *
             * Now we would move the large header buffers to the free list.
             */

            if (ngx_http_large_header_buffers_keep(c, c->pool, hc, b)
                != NGX_OK)
            {
                ngx_http_close_request(r, 0);
                return;
            }
        }
    }

    /* guard against recursive call from ngx_http_finalize_connection() */
    r->keepalive = 0;

    ngx_http_free_request(r, 0);

    ngx_http_connection_hc_set(c, hc);

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_close_connection(c);
        return;
    }

    wev = c->write;
    ngx_safe_event_set_handler(wev, ngx_http_empty_event_handler);

    if (b->pos < b->last) {

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "pipelined request");

        ngx_safe_log_set_action(c->log,
                                "reading client pipelined request line");

        r = ngx_http_create_request(c);
        if (r == NULL) {
            ngx_http_close_connection(c);
            return;
        }

        r->pipeline = 1;

        ngx_http_connection_request_set(c, r);

        c->sent = 0;
        c->destroyed = 0;
        c->pipeline = 1;

        if (rev->timer_set) {
            ngx_safe_del_timer(rev);
        }

        ngx_safe_event_set_handler(rev, ngx_http_process_request_line);
        ngx_safe_post_event(rev);
        return;
    }

    /*
     * To keep a memory footprint as small as possible for an idle keepalive
     * connection we try to free c->buffer's memory if it was allocated outside
     * the c->pool.  The large header buffers are always allocated outside the
     * c->pool and are freed too.
     */

    b = c->buffer;

    if (b) {
        if (ngx_http_buffer_pfree(c, b) == NGX_OK) {

            /*
             * the special note for ngx_http_keepalive_handler() that
             * c->buffer's memory was freed
             */

            ngx_http_buffer_mark_freed_pos(b);

        } else {
            ngx_safe_buf_set_data(b, 0, 0);
        }
    }

    ngx_http_large_header_buffers_free(c, hc);

#if (NGX_HTTP_SSL)
    if (c->ssl) {
        ngx_ssl_free_buffer(c);
    }
#endif

    ngx_safe_event_set_handler(rev, ngx_http_keepalive_handler);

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

    if (clcf->keepalive_min_timeout > 0
        && clcf->keepalive_timeout > clcf->keepalive_min_timeout)
    {
        hc->keepalive_timeout = clcf->keepalive_timeout
                                - clcf->keepalive_min_timeout;

    } else {
        hc->keepalive_timeout = 0;
    }

    ngx_safe_add_timer(rev, clcf->keepalive_timeout - hc->keepalive_timeout);

    if (rev->ready) {
        ngx_safe_post_event(rev);
    }
}


static void
ngx_http_keepalive_handler(ngx_event_t *rev)
{
    size_t                  size;
    ssize_t                 n;
    ngx_buf_t              *b;
    ngx_connection_t       *c;
    ngx_http_request_t     *r;
    ngx_http_connection_t  *hc;

    c = ngx_safe_event_connection(rev);
    hc = ngx_http_connection_hc(c);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http keepalive handler");

    if (!ngx_safe_worker_exiting()
         && rev->timedout
         && hc->keepalive_timeout > 0)
    {
        c->idle = 1;
        ngx_reusable_connection(c, 1);

        ngx_safe_add_timer(rev, hc->keepalive_timeout);

        hc->keepalive_timeout = 0;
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

    b = c->buffer;

    if (b == NULL) {
        /* ngx_http_set_keepalive runs only after a request read into it */
        ngx_http_close_connection(c);
        return;
    }

    size = b->end - b->start;

    if (b->pos == NULL) {

        /*
         * The c->buffer's memory was freed by ngx_http_set_keepalive().
         * However, the c->buffer->start and c->buffer->end were not changed
         * to keep the buffer size.
         */

        if (ngx_http_buffer_realloc(c, b, size) != NGX_OK) {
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

    n = ngx_safe_connection_recv(c, b->start + (b->last - b->start), size);
    c->log_error = NGX_ERROR_INFO;

    if (n == NGX_AGAIN) {
        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_http_close_connection(c);
            return;
        }

        /*
         * Like ngx_http_set_keepalive() we are trying to not hold
         * c->buffer's memory for a keepalive connection.
         */

        if (ngx_http_buffer_pfree(c, b) == NGX_OK) {

            /*
             * the special note that c->buffer's memory was freed
             */

            ngx_http_buffer_mark_freed_pos(b);
        }

        return;
    }

    if (n == NGX_ERROR) {
        ngx_http_close_connection(c);
        return;
    }

    ngx_safe_log_set_handler(c->log, NULL);

    if (n == 0) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, ngx_socket_errno,
                     "client %V closed keepalive connection",
                     NGX_SAFE_STR(&c->addr_text));
        ngx_http_close_connection(c);
        return;
    }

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

    ngx_http_connection_request_set(c, r);

    c->sent = 0;
    c->destroyed = 0;

    ngx_safe_del_timer(rev);

    ngx_safe_event_set_handler(rev, ngx_http_process_request_line);
    ngx_http_process_request_line(rev);
}


static void
ngx_http_set_lingering_close(ngx_connection_t *c)
{
    ngx_event_t               *rev, *wev;
    ngx_http_request_t        *r;
    ngx_http_core_loc_conf_t  *clcf;

    r = ngx_http_connection_request(c);

    clcf = ngx_safe_http_core_loc_conf(r);

    if (r->lingering_time == 0) {
        r->lingering_time = ngx_safe_timeofday().sec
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
    ngx_safe_event_set_handler(rev, ngx_http_lingering_close_handler);

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_close_request(r, 0);
        return;
    }

    wev = c->write;
    ngx_safe_event_set_handler(wev, ngx_http_empty_event_handler);

    if (wev->active && (ngx_safe_event_flags() & NGX_USE_LEVEL_EVENT)) {
        if (ngx_safe_del_event(wev, NGX_WRITE_EVENT, 0) != NGX_OK) {
            ngx_http_close_request(r, 0);
            return;
        }
    }

    if (ngx_shutdown_socket(c->fd, NGX_WRITE_SHUTDOWN) == -1) {
        ngx_safe_connection_error(c, ngx_socket_errno,
                                  ngx_shutdown_socket_n " failed");
        ngx_http_close_request(r, 0);
        return;
    }

    c->close = 0;
    ngx_reusable_connection(c, 1);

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
    ngx_http_core_loc_conf_t  *clcf;
    u_char                     buffer[NGX_HTTP_LINGERING_BUFFER_SIZE];

    c = ngx_safe_event_connection(rev);
    r = ngx_http_connection_request(c);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http lingering close handler");

    if (rev->timedout || c->close) {
        ngx_http_close_request(r, 0);
        return;
    }

    timer = (ngx_msec_t) r->lingering_time
            - (ngx_msec_t) ngx_safe_timeofday().sec;
    if ((ngx_msec_int_t) timer <= 0) {
        ngx_http_close_request(r, 0);
        return;
    }

    do {
        n = ngx_safe_connection_recv(c, buffer, NGX_HTTP_LINGERING_BUFFER_SIZE);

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
        ngx_http_close_request(r, 0);
        return;
    }

    clcf = ngx_safe_http_core_loc_conf(r);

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


/*
 * Handlers declared in nginx's headers, which this program cannot take the
 * address of (a function of a -isystem header is checked only when called
 * by name); each is called by name here and this one's address is stored.
 */
static void
ngx_http_block_reading_handler(ngx_http_request_t *r)
{
    ngx_http_block_reading(r);
}


static void
ngx_http_test_reading_handler(ngx_http_request_t *r)
{
    ngx_http_test_reading(r);
}


static void
ngx_http_request_empty_event_handler(ngx_http_request_t *r)
{
    ngx_http_request_empty_handler(r);
}


static void
ngx_http_discarded_body_handler(ngx_http_request_t *r)
{
    ngx_http_discarded_request_body_handler(r);
}


static void
ngx_http_run_phases_handler(ngx_http_request_t *r)
{
    ngx_http_core_run_phases(r);
}


static void
ngx_http_empty_event_handler(ngx_event_t *ev)
{
    ngx_http_empty_handler(ev);
}


/*
 * b alone, in a chain link on the stack as nginx sends it: the output
 * filters copy what they keep of the link, and a link is a pool block in
 * checked code
 */
__unsafe static ngx_int_t
ngx_http_output_buf(ngx_http_request_t *r, ngx_buf_t *b)
{
    ngx_chain_t  out;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


ngx_int_t
ngx_http_send_special(ngx_http_request_t *r, ngx_uint_t flags)
{
    ngx_buf_t  *b;

    b = ngx_calloc_buf(r->pool);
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

    return ngx_http_output_buf(r, b);
}


static ngx_int_t
ngx_http_post_action(ngx_http_request_t *r)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_safe_http_core_loc_conf(r);

    if (clcf->post_action.data == NULL) {
        return NGX_DECLINED;
    }

    if (r->post_action && r->uri_changes == 0) {
        return NGX_DECLINED;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "post action: \"%V\"", &clcf->post_action);

    r->main->count--;

    r->http_version = NGX_HTTP_VERSION_9;
    r->header_only = 1;
    r->post_action = 1;

    ngx_safe_http_set_read_event_handler(r, ngx_http_block_reading_handler);

    /* nginx read data[0], the NUL after an empty one */
    if (clcf->post_action.len && clcf->post_action.data[0] == '/') {
        ngx_http_internal_redirect(r, &clcf->post_action, NULL);

    } else {
        ngx_http_named_location(r, &clcf->post_action);
    }

    return NGX_OK;
}


void
ngx_http_close_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_connection_t  *c;

    r = r->main;
    c = r->connection;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http request count:%d blk:%d", r->count, r->blocked);

    if (r->count == 0) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0, "http request count is zero");
    }

    r->count--;

    if (r->count || r->blocked) {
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


/* SO_LINGER with a zero time, so that closing the socket resets it */
__unsafe static int
ngx_http_reset_on_close(ngx_connection_t *c)
{
    struct linger  linger;

    linger.l_onoff = 1;
    linger.l_linger = 0;

    return setsockopt(c->fd, SOL_SOCKET, SO_LINGER,
                      (const void *) &linger, sizeof(struct linger));
}


void
ngx_http_free_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_log_t                 *log;
    ngx_http_cleanup_t        *cln;
    ngx_http_core_loc_conf_t  *clcf;

    log = r->connection->log;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, log, 0, "http close request");

    if (ngx_http_request_freed(r)) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, log, 0, "http request already closed");
        return;
    }

    cln = r->cleanup;
    r->cleanup = NULL;

    while (cln) {
        if (cln->handler) {
            ngx_http_cleanup_run(cln);
        }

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
        ngx_safe_log_set_action(log, "logging request");

        ngx_http_log_request(r);
    }

    ngx_safe_log_set_action(log, "closing request");

    if (r->connection->timedout
#if (NGX_HTTP_V3)
        && r->connection->quic == NULL
#endif
       )
    {
        clcf = ngx_safe_http_core_loc_conf(r);

        if (clcf->reset_timedout_connection) {
            if (ngx_http_reset_on_close(r->connection) == -1) {
                NGX_SAFE_LOG(NGX_LOG_ALERT, log, ngx_socket_errno,
                             "setsockopt(SO_LINGER) failed");
            }
        }
    }

    /* the various request strings were allocated from r->pool */
    ngx_http_log_ctx(log)->request = NULL;

    ngx_safe_str_shrink(&r->request_line, 0);

    r->connection->destroyed = 1;

    /*
     * Setting r->pool to NULL will increase probability to catch double close
     * of request since the request object is allocated from its own pool.
     */

    ngx_http_request_pool_free(r);
}


/*
 * The log phase's handlers, an array of ngx_http_handler_pt that the log
 * modules push (ngx_http_log_init); each is a module's function.
 */
__unsafe static void
ngx_http_log_request(ngx_http_request_t *r)
{
    ngx_uint_t                  i, n;
    ngx_http_handler_pt        *log_handler;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_safe_http_core_main_conf(r);

    n = cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.nelts;
    log_handler = __unsafe_forge_bidi_indexable(ngx_http_handler_pt *,
                                  cmcf->phases[NGX_HTTP_LOG_PHASE].handlers.elts,
                                  n * sizeof(ngx_http_handler_pt));

    for (i = 0; i < n; i++) {
        log_handler[i](r);
    }
}


void
ngx_http_close_connection(ngx_connection_t *c)
{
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

    c->destroyed = 1;

    ngx_http_connection_free(c);
}


/*
 * " while <action>, client: <address>" and, between requests,
 * ", server: <listen address>" into the len bytes at buf; the bytes written
 */
static size_t
ngx_http_log_error_text(ngx_log_t *log, ngx_connection_t *c,
    ngx_uint_t request, u_char *__counted_by(len) buf, size_t len)
{
    size_t                        n, w;
    const char *__null_terminated _Nullable  action;

    n = 0;

    action = ngx_safe_log_action(log);

    if (action) {
        NGX_SAFE_SNPRINTF(&w, buf, len, " while %s", NGX_SAFE_CSTR(action));
        n = w;
    }

    NGX_SAFE_SNPRINTF(&w, buf + n, len - n, ", client: %V",
                      NGX_SAFE_STR(&c->addr_text));
    n += w;

    if (!request) {
        NGX_SAFE_SNPRINTF(&w, buf + n, len - n, ", server: %V",
                          NGX_SAFE_STR(&c->listening->addr_text));
        n += w;
    }

    return n;
}


/*
 * c->log's handler (ngx_http_init_connection): nginx's logger passes the len
 * bytes left at buf and takes the end of what was written. A request's own
 * part is r->log_handler's, ngx_http_log_error_handler for an HTTP/1 request.
 */
__unsafe static u_char *
ngx_http_log_error(ngx_log_t *log, u_char *buf, size_t len)
{
    u_char *__unsafe_indexable  p;
    size_t               n;
    ngx_http_request_t  *r;
    ngx_http_log_ctx_t  *ctx;

    p = buf;
    ctx = ngx_http_log_ctx(log);

    n = ngx_http_log_error_text(log, ctx->connection, ctx->request != NULL,
                       __unsafe_forge_bidi_indexable(u_char *, buf, len), len);

    r = ctx->request;

    if (r) {
        return r->log_handler(r, ctx->current_request,
                              __unsafe_forge_single(u_char *, p + n), len - n);
    }

    return __unsafe_forge_single(u_char *, p + n);
}


/* a chosen upstream peer's name, null before one is chosen */
__unsafe static ngx_str_t *_Nullable
ngx_http_upstream_peer_name(ngx_http_upstream_t *u)
{
    return u->peer.name;
}


__unsafe static ngx_uint_t
ngx_http_upstream_peer_unix(ngx_http_upstream_t *u)
{
#if (NGX_HAVE_UNIX_DOMAIN)
    return u->peer.sockaddr && u->peer.sockaddr->sa_family == AF_UNIX;
#else
    return 0;
#endif
}


static size_t
ngx_http_log_error_request(ngx_http_request_t *r, ngx_http_request_t *sr,
    u_char *__counted_by(len) buf, size_t len)
{
    u_char                    *p;
    size_t                     n, w, i, end;
    ngx_str_t                 *name;
    ngx_http_upstream_t       *u;
    ngx_http_core_srv_conf_t  *cscf;
    const char *__null_terminated  uri_separator;

    cscf = ngx_safe_http_core_srv_conf(r);

    NGX_SAFE_SNPRINTF(&w, buf, len, ", server: %V",
                      NGX_SAFE_STR(&cscf->server_name));
    n = w;

    if (r->request_line.data == NULL && r->request_start) {
        p = ngx_http_in_header(r, r->request_start);
        end = ngx_http_offset(ngx_http_header_in(r)->last, r->request_start);

        for (i = 0; i < end; i++) {
            if (p[i] == CR || p[i] == LF) {
                break;
            }
        }

        ngx_safe_str_set(&r->request_line, p, i);
    }

    if (r->request_line.len) {
        NGX_SAFE_SNPRINTF(&w, buf + n, len - n, ", request: \"%V\"",
                          NGX_SAFE_STR(&r->request_line));
        n += w;
    }

    if (r != sr) {
        NGX_SAFE_SNPRINTF(&w, buf + n, len - n, ", subrequest: \"%V\"",
                          NGX_SAFE_STR(&sr->uri));
        n += w;
    }

    u = sr->upstream;
    name = u ? ngx_http_upstream_peer_name(u) : NULL;

    if (u && name) {

        uri_separator = ngx_http_upstream_peer_unix(u) ? ":" : "";

        NGX_SAFE_SNPRINTF(&w, buf + n, len - n, ", upstream: \"%V%V%s%V\"",
                          NGX_SAFE_STR(&u->schema), NGX_SAFE_STR(name),
                          NGX_SAFE_CSTR(uri_separator), NGX_SAFE_STR(&u->uri));
        n += w;
    }

    if (r->headers_in.host) {
        NGX_SAFE_SNPRINTF(&w, buf + n, len - n, ", host: \"%V\"",
                          NGX_SAFE_STR(&r->headers_in.host->value));
        n += w;
    }

    if (r->headers_in.referer) {
        NGX_SAFE_SNPRINTF(&w, buf + n, len - n, ", referrer: \"%V\"",
                          NGX_SAFE_STR(&r->headers_in.referer->value));
        n += w;
    }

    return n;
}


/* r->log_handler, called by ngx_http_log_error with the len bytes at buf */
__unsafe static u_char *
ngx_http_log_error_handler(ngx_http_request_t *r, ngx_http_request_t *sr,
    u_char *buf, size_t len)
{
    u_char *__unsafe_indexable  p;

    p = buf;

    return __unsafe_forge_single(u_char *, p + ngx_http_log_error_request(r, sr,
                       __unsafe_forge_bidi_indexable(u_char *, buf, len), len));
}
