
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_event_connect.h>
#include <ngx_mail.h>
#include "ngx_mail_safe.h"


/* peer, headers and file are configuration blocks, read by accessors */
typedef struct {
    ngx_addr_t                     *_Unchecked _Nullable peer;

    ngx_msec_t                      timeout;
    ngx_flag_t                      pass_client_cert;

    ngx_str_t                       host_header;
    ngx_str_t                       uri;
    ngx_str_t                       header;

    ngx_array_t                    *_Unchecked _Nullable headers;

    u_char                         *_Unchecked file;
    ngx_uint_t                      line;
} ngx_mail_auth_http_conf_t;


typedef struct ngx_mail_auth_http_ctx_s  ngx_mail_auth_http_ctx_t;

/* c is the client connection */
typedef void (*ngx_mail_auth_http_handler_pt)(ngx_connection_t *c);

/*
 * The request's state: a block of its own pool, ctx->pool, which nothing
 * outside it can own (the session is a block of the client's pool). request
 * and response are blocks of that pool. A header is found as offsets into
 * response->start, not pointers into it. addr, port and errmsg point into
 * the response; err and errcode into the client's pool or a static string.
 */
struct ngx_mail_auth_http_ctx_s {
    ngx_buf_t                      *_Unchecked request;
    ngx_buf_t                      *_Unchecked _Nullable response;
    ngx_peer_connection_t           peer;

    ngx_mail_auth_http_handler_pt   handler;

    ngx_uint_t                      state;

    size_t                          header_name_start;
    size_t                          header_name_end;
    size_t                          header_start;
    size_t                          header_end;

    ngx_str_t                       addr;
    ngx_str_t                       port;
    ngx_str_t                       err;
    ngx_str_t                       errmsg;
    ngx_str_t                       errcode;

    time_t                          sleep;

    ngx_pool_t                     *_Unchecked pool;
};


static void ngx_mail_auth_http_write_handler(ngx_event_t *wev);
static void ngx_mail_auth_http_read_handler(ngx_event_t *rev);
static void ngx_mail_auth_http_ignore_status_line(ngx_connection_t *c);
static void ngx_mail_auth_http_process_headers(ngx_connection_t *c);
static void ngx_mail_auth_sleep_handler(ngx_event_t *rev);
static ngx_int_t ngx_mail_auth_http_parse_header_line(
    ngx_mail_auth_http_ctx_t *ctx);
static void ngx_mail_auth_http_block_read(ngx_event_t *rev);
static void ngx_mail_auth_http_dummy_handler(ngx_event_t *ev);
static ngx_buf_t *_Nullable ngx_mail_auth_http_create_request(
    ngx_pool_t *pool, ngx_connection_t *c);
static ngx_int_t ngx_mail_auth_http_escape(ngx_pool_t *pool, const ngx_str_t *text,
    ngx_str_t *escaped);

static void *_Nullable ngx_mail_auth_http_create_conf(ngx_conf_t *cf);
static char *_Nullable ngx_mail_auth_http_merge_conf(ngx_conf_t *cf,
    void *parent, void *child);
static char *_Nullable ngx_mail_auth_http(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *_Nullable ngx_mail_auth_http_header(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);


/*
 * The module's tables and strings: nginx writes them only while it reads the
 * configuration (ctx_index), and each worker is one thread.
 */
__unsafe static ngx_command_t  ngx_mail_auth_http_commands[] = {

    { ngx_string("auth_http"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE1,
      ngx_mail_auth_http,
      NGX_MAIL_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_http_timeout"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_auth_http_conf_t, timeout),
      NULL },

    { ngx_string("auth_http_header"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE2,
      ngx_mail_auth_http_header,
      NGX_MAIL_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_http_pass_client_cert"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_auth_http_conf_t, pass_client_cert),
      NULL },

      ngx_null_command
};


__unsafe static ngx_mail_module_t  ngx_mail_auth_http_module_ctx = {
    NULL,                                  /* protocol */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_mail_auth_http_create_conf,        /* create server configuration */
    ngx_mail_auth_http_merge_conf          /* merge server configuration */
};


__unsafe ngx_module_t  ngx_mail_auth_http_module = {
    NGX_MODULE_V1,
    &ngx_mail_auth_http_module_ctx,        /* module context */
    ngx_mail_auth_http_commands,           /* module directives */
    NGX_MAIL_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


__unsafe static u_char  ngx_mail_auth_http_plain[] = "plain";
__unsafe static u_char  ngx_mail_auth_http_apop[] = "apop";
__unsafe static u_char  ngx_mail_auth_http_cram_md5[] = "cram-md5";
__unsafe static u_char  ngx_mail_auth_http_external[] = "external";
__unsafe static u_char  ngx_mail_auth_http_none[] = "none";

__unsafe static ngx_str_t   ngx_mail_auth_http_method[] = {
    { 5, ngx_mail_auth_http_plain },
    { 5, ngx_mail_auth_http_plain },
    { 5, ngx_mail_auth_http_plain },
    { 4, ngx_mail_auth_http_apop },
    { 8, ngx_mail_auth_http_cram_md5 },
    { 8, ngx_mail_auth_http_external },
    { 4, ngx_mail_auth_http_none }
};

/* the Auth-Method of s->auth_method, a 3-bit field: the table has its 7 values */
static ngx_str_t
ngx_mail_auth_http_method_name(ngx_uint_t m)
{
    return ngx_mail_auth_http_method[m];
}

NGX_SAFE_STATIC_STR(ngx_mail_smtp_errcode, "535 5.7.0");
NGX_SAFE_STATIC_STR(ngx_mail_auth_http_localhost, "localhost");
NGX_SAFE_STATIC_STR(ngx_mail_auth_http_root, "/");


NGX_MAIL_CONF_OF(ngx_mail_auth_http_conf, ngx_mail_auth_http_conf_t,
                 ngx_mail_auth_http, srv)
NGX_CONF_OF(ngx_mail_auth_http_conf_of, ngx_mail_auth_http_conf_t)


/*
 * s->ctx[] holds each module's context, ngx_mail_max_module of them; this
 * module's is the request state, or null before the first request and once
 * its pool is destroyed (nginx left the freed pointer there)
 */
__unsafe static ngx_mail_auth_http_ctx_t *_Nullable
ngx_mail_auth_http_get_ctx(const ngx_mail_session_t *s)
{
    return ((void **__unsafe_indexable) s->ctx)
               [ngx_mail_auth_http_module.ctx_index];
}


/* moves the request state into the session's slot (null clears it) */
__unsafe static void
ngx_mail_auth_http_set_ctx(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *_Owned _Nullable ctx)
{
    ((void **__unsafe_indexable) s->ctx)[ngx_mail_auth_http_module.ctx_index]
        = ctx;
}


/* the request state of a running request: its handlers run only while it is
   set (each path that ends it closes the peer first); null stops here */
static ngx_mail_auth_http_ctx_t *
ngx_mail_auth_http_ctx(const ngx_mail_session_t *s)
{
    ngx_mail_auth_http_ctx_t  *_Nullable ctx;

    ctx = ngx_mail_auth_http_get_ctx(s);

    if (ctx == NULL) {
        ngx_abort();
    }

    return ctx;
}


/*
 * A new request state in its own pool, which it keeps in ctx->pool: the
 * pool-block rule refuses a struct with pointers (and ctx owns the pool it is
 * in, which no type can say). On failure the pool is destroyed.
 */
__unsafe static ngx_mail_auth_http_ctx_t *_Owned _Nullable
ngx_mail_auth_http_ctx_create(ngx_pool_t *_Owned pool)
{
    ngx_mail_auth_http_ctx_t  *ctx;

    ctx = ngx_pcalloc(pool, sizeof(ngx_mail_auth_http_ctx_t));
    if (ctx == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    ctx->pool = pool;

    return ctx;
}


/* destroys a request state that was never set in the session */
__unsafe static void
ngx_mail_auth_http_ctx_destroy(ngx_mail_auth_http_ctx_t *_Owned ctx)
{
    ngx_destroy_pool(ctx->pool);
}


/*
 * Ends the session's request: destroying ctx->pool frees ctx itself, so the
 * slot is cleared first. Takes s non-const, so the checker ends every ctx
 * the caller got from s.
 */
__unsafe static void
ngx_mail_auth_http_free(ngx_mail_session_t *s)
{
    ngx_mail_auth_http_ctx_t  *_Nullable ctx;

    ctx = ngx_mail_auth_http_get_ctx(s);
    ngx_mail_auth_http_set_ctx(s, NULL);

    if (ctx) {
        ngx_destroy_pool(ctx->pool);
    }
}


static ngx_pool_t *
ngx_mail_auth_http_pool(const ngx_mail_auth_http_ctx_t *ctx)
{
    __unsafe {
        return ctx->pool;
    }
}


static ngx_buf_t *
ngx_mail_auth_http_request(const ngx_mail_auth_http_ctx_t *ctx)
{
    __unsafe {
        return ctx->request;
    }
}


static ngx_buf_t *_Nullable
ngx_mail_auth_http_response(const ngx_mail_auth_http_ctx_t *ctx)
{
    __unsafe {
        return ctx->response;
    }
}


/* the parsers run only after the read handler made the response */
static ngx_buf_t *
ngx_mail_auth_http_response_of(const ngx_mail_auth_http_ctx_t *ctx)
{
    ngx_buf_t  *_Nullable b;

    b = ngx_mail_auth_http_response(ctx);

    if (b == NULL) {
        ngx_abort();
    }

    return b;
}


/*
 * The peer's address, name and log are the configuration's and the client
 * connection's, which outlive the request
 */
__unsafe static void
ngx_mail_auth_http_peer_init(ngx_peer_connection_t *peer,
    const ngx_mail_auth_http_conf_t *ahcf, const ngx_log_t *log)
{
    peer->sockaddr = ahcf->peer->sockaddr;
    peer->socklen = ahcf->peer->socklen;
    peer->name = &ahcf->peer->name;
    peer->get = ngx_event_get_peer;
    peer->log = (ngx_log_t *) log;
    peer->log_error = NGX_ERROR_ERR;
}


/* the auth_http server's connection, open from ngx_event_connect_peer until
   one of the paths below closes it */
static ngx_connection_t *
ngx_mail_auth_http_peer(const ngx_mail_auth_http_ctx_t *ctx)
{
    if (ctx->peer.connection == NULL) {
        ngx_abort();
    }

    return ctx->peer.connection;
}


/* the client's read handler is the protocol's: a function pointer of the
   protocol's static struct, found from c so no borrow of c is passed with it */
__unsafe static void
ngx_mail_auth_http_set_auth_state(ngx_connection_t *c)
{
    c->read->handler = ngx_mail_core_srv_conf(ngx_mail_session(c))
                           ->protocol->auth_state;
}


/*
 * A new upstream address in the client's pool, parsed from text; *rc is
 * ngx_parse_addr's (NGX_OK, NGX_DECLINED: not an address, NGX_ERROR), or
 * NGX_ERROR if the allocation failed. The pool-block rule refuses
 * ngx_addr_t's sockaddr pointer, which ngx_parse_addr sets to a block of the
 * pool; c is const as for ngx_mail_pnalloc.
 */
__unsafe static ngx_addr_t *_Nullable
ngx_mail_auth_http_parse_peer(const ngx_connection_t *c, const ngx_str_t *text,
    ngx_int_t *rc)
{
    ngx_addr_t  *peer;

    peer = ngx_pcalloc(c->pool, sizeof(ngx_addr_t));
    if (peer == NULL) {
        *rc = NGX_ERROR;
        return NULL;
    }

    *rc = ngx_parse_addr(c->pool, peer, text->data, text->len);

    return *rc == NGX_OK ? peer : NULL;
}


/* closes the auth_http connection, ends the request, and answers the client
   with the protocol's internal error (the paths that failed mid-request) */
static void
ngx_mail_auth_http_abort(ngx_connection_t *c)
{
    ngx_mail_auth_http_ctx_t  *ctx;

    ctx = ngx_mail_auth_http_ctx(ngx_mail_session(c));

    ngx_close_connection(ngx_mail_auth_http_peer(ctx));
    ngx_mail_auth_http_free(ngx_mail_session(c));
    ngx_mail_internal_server_error(c);
}


/*
 * Ends the request (the peer is closed) and proxies to the upstream at peer,
 * a block of the client's pool, which the request's end leaves alone. The
 * checker sees peer as the client's and refuses it next to c, so it comes
 * _Unchecked and is followed (by proxy_init) only inside __unsafe.
 */
static void
ngx_mail_auth_http_proxy(ngx_connection_t *c, ngx_addr_t *_Unchecked peer)
{
    ngx_mail_auth_http_free(ngx_mail_session(c));

    __unsafe {
        ngx_mail_proxy_init(c, peer);
    }
}


/* abort from an event of the auth_http connection: its client is found again,
   since a call that changed the event ended the borrow */
static void
ngx_mail_auth_http_peer_abort(ngx_event_t *ev)
{
    ngx_connection_t  *_Nullable c, *peer;

    peer = ngx_safe_event_connection(ev);
    c = ngx_mail_peer_client(peer);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(peer);
        return;
    }

    ngx_mail_auth_http_abort(c);
}


/* ends the request and answers the internal error; the peer is closed */
static void
ngx_mail_auth_http_error(ngx_connection_t *c)
{
    ngx_mail_auth_http_free(ngx_mail_session(c));
    ngx_mail_internal_server_error(c);
}


void
ngx_mail_auth_http_init(ngx_connection_t *c)
{
    ngx_int_t                   rc;
    ngx_msec_t                  timeout;
    ngx_buf_t                  *request;
    ngx_pool_t                 *_Owned _Nullable pool;
    ngx_connection_t           *peer;
    ngx_mail_session_t         *s;
    ngx_mail_auth_http_ctx_t   *_Owned _Nullable new;
    ngx_mail_auth_http_ctx_t   *ctx;
    ngx_mail_auth_http_conf_t  *ahcf;

    ngx_safe_log_set_action(c->log, "in http auth state");

    pool = ngx_create_pool(2048, c->log);
    if (pool == NULL) {
        ngx_mail_internal_server_error(c);
        return;
    }

    new = ngx_mail_auth_http_ctx_create(pool);
    if (new == NULL) {
        ngx_mail_internal_server_error(c);
        return;
    }

    request = ngx_mail_auth_http_create_request(ngx_mail_auth_http_pool(new),
                                                c);
    if (request == NULL) {
        ngx_mail_auth_http_ctx_destroy(new);
        ngx_mail_internal_server_error(c);
        return;
    }

    new->request = request;

    s = ngx_mail_session(c);
    ahcf = ngx_mail_auth_http_conf(s);

    ngx_mail_auth_http_peer_init(&new->peer, ahcf, c->log);

    ngx_mail_auth_http_set_ctx(s, new);

    ahcf = ngx_mail_auth_http_conf(s);
    ctx = ngx_mail_auth_http_ctx(s);

    rc = ngx_event_connect_peer(&ctx->peer);

    /* NGX_OK and NGX_AGAIN always come with a connection */
    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED
        || ctx->peer.connection == NULL)
    {
        if (ctx->peer.connection) {
            ngx_close_connection(ctx->peer.connection);
        }

        ngx_mail_auth_http_error(c);
        return;
    }

    peer = ctx->peer.connection;

    ngx_mail_peer_attach(peer, c, ngx_mail_auth_http_pool(ctx));

    ngx_mail_set_event_handler(c->read, ngx_mail_auth_http_block_read);
    ngx_mail_set_event_handler(peer->read, ngx_mail_auth_http_read_handler);
    ngx_mail_set_event_handler(peer->write, ngx_mail_auth_http_write_handler);

    ctx->handler = ngx_mail_auth_http_ignore_status_line;

    timeout = ngx_mail_auth_http_conf(ngx_mail_session(c))->timeout;

    ngx_safe_add_timer(peer->read, timeout);
    ngx_safe_add_timer(peer->write, timeout);

    if (rc == NGX_OK) {
        ngx_mail_auth_http_write_handler(peer->write);
        return;
    }
}


static void
ngx_mail_auth_http_write_handler(ngx_event_t *wev)
{
    ssize_t                     n, size;
    ngx_buf_t                  *b;
    ngx_connection_t           *c, *peer;
    ngx_mail_session_t         *s;
    ngx_mail_auth_http_ctx_t   *ctx;
    ngx_mail_auth_http_conf_t  *ahcf;

    peer = ngx_safe_event_connection(wev);
    c = ngx_mail_peer_client(peer);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(peer);
        return;
    }

    s = ngx_mail_session(c);

    ctx = ngx_mail_auth_http_ctx(s);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, peer->log, 0,
                       "mail auth http write handler");

    if (wev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_ERR, peer->log, NGX_ETIMEDOUT,
                     "auth http server %V timed out",
                     NGX_SAFE_STR(ctx->peer.name));
        ngx_mail_auth_http_peer_abort(wev);
        return;
    }

    b = ngx_mail_auth_http_request(ctx);

    size = b->last - b->pos;

    n = ngx_safe_connection_send(peer, b->pos, size);

    if (n == NGX_ERROR) {
        ngx_mail_auth_http_peer_abort(wev);
        return;
    }

    if (n > 0) {
        ngx_safe_buf_set_data(b, b->pos - b->start + n, b->last - b->start);

        if (n == size) {
            ngx_mail_set_event_handler(wev, ngx_mail_auth_http_dummy_handler);

            if (wev->timer_set) {
                ngx_safe_del_timer(wev);
            }

            if (ngx_handle_write_event(wev, 0) != NGX_OK) {
                ngx_mail_auth_http_peer_abort(wev);
            }

            return;
        }
    }

    if (!wev->timer_set) {
        ahcf = ngx_mail_auth_http_conf(s);
        ngx_safe_add_timer(wev, ahcf->timeout);
    }
}


/*
 * Where a read of the response goes: nginx reads at pos, with room
 * end - last. Every parser leaves pos at last when it wants more, so this is
 * last; the pointer is made from start so it is bounded by end.
 */
static u_char *__bidi_indexable
ngx_mail_auth_http_read_at(ngx_buf_t *b)
{
    return b->start + (b->pos - b->start);
}


static void
ngx_mail_auth_http_read_handler(ngx_event_t *rev)
{
    ssize_t                     n, size;
    ngx_buf_t                  *_Nullable b;
    ngx_connection_t           *c, *peer;
    ngx_mail_session_t         *s;
    ngx_mail_auth_http_ctx_t   *ctx;

    peer = ngx_safe_event_connection(rev);
    c = ngx_mail_peer_client(peer);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(peer);
        return;
    }

    s = ngx_mail_session(c);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, peer->log, 0,
                       "mail auth http read handler");

    ctx = ngx_mail_auth_http_ctx(s);

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_ERR, peer->log, NGX_ETIMEDOUT,
                     "auth http server %V timed out",
                     NGX_SAFE_STR(ctx->peer.name));
        ngx_mail_auth_http_peer_abort(rev);
        return;
    }

    b = ngx_mail_auth_http_response(ctx);

    if (b == NULL) {
        b = ngx_create_temp_buf(ngx_mail_auth_http_pool(ctx), 1024);
        if (b == NULL) {
            ngx_mail_auth_http_peer_abort(rev);
            return;
        }

        ctx->response = b;
    }

    size = b->end - b->last;

    n = ngx_safe_connection_recv(peer, ngx_mail_auth_http_read_at(b), size);

    if (n > 0) {
        ngx_safe_buf_set_data(b, b->pos - b->start, b->last - b->start + n);

        ctx->handler(c);
        return;
    }

    if (n == NGX_AGAIN) {
        return;
    }

    ngx_mail_auth_http_peer_abort(rev);
}


static void
ngx_mail_auth_http_ignore_status_line(ngx_connection_t *c)
{
    u_char                     ch;
    size_t                     i;
    ngx_buf_t                 *b;
    ngx_mail_session_t        *s;
    ngx_mail_auth_http_ctx_t  *ctx;
    enum  {
        sw_start = 0,
        sw_H,
        sw_HT,
        sw_HTT,
        sw_HTTP,
        sw_skip,
        sw_almost_done
    } state;

    s = ngx_mail_session(c);
    ctx = ngx_mail_auth_http_ctx(s);
    b = ngx_mail_auth_http_response_of(ctx);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth http process status line");

    state = ctx->state;

    /* i is the offset of nginx's p from start */
    for (i = b->pos - b->start; i < (size_t) (b->last - b->start); i++) {
        ch = b->start[i];

        switch (state) {

        /* "HTTP/" */
        case sw_start:
            if (ch == 'H') {
                state = sw_H;
                break;
            }
            goto next;

        case sw_H:
            if (ch == 'T') {
                state = sw_HT;
                break;
            }
            goto next;

        case sw_HT:
            if (ch == 'T') {
                state = sw_HTT;
                break;
            }
            goto next;

        case sw_HTT:
            if (ch == 'P') {
                state = sw_HTTP;
                break;
            }
            goto next;

        case sw_HTTP:
            if (ch == '/') {
                state = sw_skip;
                break;
            }
            goto next;

        /* any text until end of line */
        case sw_skip:
            switch (ch) {
            case CR:
                state = sw_almost_done;

                break;
            case LF:
                goto done;
            }
            break;

        /* end of status line */
        case sw_almost_done:
            if (ch == LF) {
                goto done;
            }

            NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0,
                         "auth http server %V sent invalid response",
                         NGX_SAFE_STR(ctx->peer.name));
            ngx_mail_auth_http_abort(c);
            return;
        }
    }

    ngx_safe_buf_set_data(b, i, b->last - b->start);
    ctx->state = state;

    return;

next:

    /* nginx set p to start - 1 and pos to p + 1: the response is read again
       from its start as headers */
    ngx_safe_buf_set_data(b, 0, b->last - b->start);
    goto handle;

done:

    ngx_safe_buf_set_data(b, i + 1, b->last - b->start);

handle:

    ctx->state = 0;
    ctx->handler = ngx_mail_auth_http_process_headers;
    ctx->handler(c);
}


/* ngx_strncasecmp takes a u_char * for the literal, which it only reads */
static ngx_int_t
ngx_mail_auth_http_strncasecmp(u_char *__counted_by(n) name,
    const char *__counted_by(n) lit, size_t n)
{
    __unsafe {
        return ngx_strncasecmp(name, (u_char *) lit, n);
    }
}


/* name has len bytes; the header is lit (sizeof - 1 bytes), any case */
#define ngx_mail_auth_http_is(name, len, lit)                                 \
    ((len) == sizeof(lit) - 1                                                 \
     && ngx_mail_auth_http_strncasecmp(name, lit, sizeof(lit) - 1) == 0)


static void
ngx_mail_auth_http_process_headers(ngx_connection_t *c)
{
    u_char                    *p, *start, *name, *value;
    time_t                     timer;
    size_t                     len, size;
    ngx_int_t                  rc, port, n;
    ngx_buf_t                 *b;
    ngx_addr_t                *_Nullable peer;
    ngx_mail_session_t        *s;
    ngx_mail_auth_http_ctx_t  *ctx;

    s = ngx_mail_session(c);
    ctx = ngx_mail_auth_http_ctx(s);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth http process headers");

    for ( ;; ) {
        rc = ngx_mail_auth_http_parse_header_line(ctx);

        if (rc == NGX_OK) {

            b = ngx_mail_auth_http_response_of(ctx);
            name = b->start + ctx->header_name_start;
            value = b->start + ctx->header_start;

            len = ctx->header_name_end - ctx->header_name_start;
            size = ctx->header_end - ctx->header_start;

            NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                               "mail auth http header: \"%*s: %*s\"",
                               NGX_SAFE_BYTES(name, len),
                               NGX_SAFE_BYTES(value, size));

            if (ngx_mail_auth_http_is(name, len, "Auth-Status")) {
                len = size;

                if (len == 2
                    && value[0] == 'O'
                    && value[1] == 'K')
                {
                    continue;
                }

                if (len == 4
                    && value[0] == 'W'
                    && value[1] == 'A'
                    && value[2] == 'I'
                    && value[3] == 'T')
                {
                    s->auth_wait = 1;
                    continue;
                }

                ngx_safe_str_set(&ctx->errmsg, value, len);

                switch (s->protocol) {

                case NGX_MAIL_POP3_PROTOCOL:
                    size = sizeof("-ERR ") - 1 + len + sizeof(CRLF) - 1;
                    break;

                case NGX_MAIL_IMAP_PROTOCOL:
                    size = s->tag.len + sizeof("NO ") - 1 + len
                           + sizeof(CRLF) - 1;
                    break;

                default: /* NGX_MAIL_SMTP_PROTOCOL */
                    ctx->err = ctx->errmsg;
                    continue;
                }

                start = ngx_mail_pnalloc(c, size);
                if (start == NULL) {
                    ngx_mail_auth_http_abort(c);
                    return;
                }

                p = start;

                switch (s->protocol) {

                case NGX_MAIL_POP3_PROTOCOL:
                    *p++ = '-'; *p++ = 'E'; *p++ = 'R'; *p++ = 'R'; *p++ = ' ';
                    break;

                case NGX_MAIL_IMAP_PROTOCOL:
                    p = ngx_safe_cpymem(p, s->tag.data, s->tag.len);
                    *p++ = 'N'; *p++ = 'O'; *p++ = ' ';
                    break;

                default: /* NGX_MAIL_SMTP_PROTOCOL */
                    break;
                }

                p = ngx_safe_cpymem(p, value, len);
                *p++ = CR; *p++ = LF;

                ngx_safe_str_set(&ctx->err, start, p - start);

                continue;
            }

            if (ngx_mail_auth_http_is(name, len, "Auth-Server")) {
                ngx_safe_str_set(&ctx->addr, value, size);

                continue;
            }

            if (ngx_mail_auth_http_is(name, len, "Auth-Port")) {
                ngx_safe_str_set(&ctx->port, value, size);

                continue;
            }

            /*
             * nginx set s->login.len before the allocation, so a failed one
             * left a login of len bytes at null; the login is set whole here
             */
            if (ngx_mail_auth_http_is(name, len, "Auth-User")) {
                p = ngx_mail_pnalloc(c, size);
                if (p == NULL) {
                    ngx_mail_auth_http_abort(c);
                    return;
                }

                ngx_memcpy(p, value, size);
                ngx_safe_str_set(&s->login, p, size);

                continue;
            }

            if (ngx_mail_auth_http_is(name, len, "Auth-Pass")) {
                p = ngx_mail_pnalloc(c, size);
                if (p == NULL) {
                    ngx_mail_auth_http_abort(c);
                    return;
                }

                ngx_memcpy(p, value, size);
                ngx_safe_str_set(&s->passwd, p, size);

                continue;
            }

            if (ngx_mail_auth_http_is(name, len, "Auth-Wait")) {
                n = ngx_atoi(value, size);

                if (n != NGX_ERROR) {
                    ctx->sleep = n;
                }

                continue;
            }

            if (ngx_mail_auth_http_is(name, len, "Auth-Error-Code")) {
                p = ngx_mail_pnalloc(c, size);
                if (p == NULL) {
                    ngx_mail_auth_http_abort(c);
                    return;
                }

                ngx_memcpy(p, value, size);
                ngx_safe_str_set(&ctx->errcode, p, size);

                continue;
            }

            /* ignore other headers */

            continue;
        }

        if (rc == NGX_DONE) {
            NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                               "mail auth http header done");

            ngx_close_connection(ngx_mail_auth_http_peer(ctx));

            s = ngx_mail_session(c);
            ctx = ngx_mail_auth_http_ctx(s);

            if (ctx->err.len) {

                NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                             "client login failed: \"%V\"",
                             NGX_SAFE_STR(&ctx->errmsg));

                if (s->protocol == NGX_MAIL_SMTP_PROTOCOL) {

                    if (ctx->errcode.len == 0) {
                        ctx->errcode = ngx_mail_smtp_errcode;
                    }

                    size = ctx->errcode.len + ctx->errmsg.len
                           + sizeof(" " CRLF) - 1;

                    start = ngx_mail_pnalloc(c, size);
                    if (start == NULL) {
                        ngx_mail_auth_http_error(c);
                        return;
                    }

                    p = ngx_safe_cpymem(start, ctx->errcode.data,
                                        ctx->errcode.len);
                    *p++ = ' ';
                    p = ngx_safe_cpymem(p, ctx->errmsg.data, ctx->errmsg.len);
                    *p++ = CR; *p = LF;

                    ngx_safe_str_set(&ctx->err, start, size);
                }

                s->out = ctx->err;
                timer = ctx->sleep;

                ngx_mail_auth_http_free(s);

                if (timer == 0) {
                    s->quit = 1;
                    ngx_mail_send_conn(c);
                    return;
                }

                ngx_safe_add_timer(c->read, (ngx_msec_t) (timer * 1000));

                ngx_mail_set_event_handler(c->read,
                                           ngx_mail_auth_sleep_handler);

                return;
            }

            if (s->auth_wait) {
                timer = ctx->sleep;

                ngx_mail_auth_http_free(s);

                if (timer == 0) {
                    ngx_mail_auth_http_init(c);
                    return;
                }

                ngx_safe_add_timer(c->read, (ngx_msec_t) (timer * 1000));

                ngx_mail_set_event_handler(c->read,
                                           ngx_mail_auth_sleep_handler);

                return;
            }

            if (ctx->addr.len == 0 || ctx->port.len == 0) {
                NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0,
                             "auth http server %V did not send server or port",
                             NGX_SAFE_STR(ctx->peer.name));
                ngx_mail_auth_http_error(c);
                return;
            }

            if (s->passwd.data == NULL
                && s->protocol != NGX_MAIL_SMTP_PROTOCOL)
            {
                NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0,
                             "auth http server %V did not send password",
                             NGX_SAFE_STR(ctx->peer.name));
                ngx_mail_auth_http_error(c);
                return;
            }

            peer = ngx_mail_auth_http_parse_peer(c, &ctx->addr, &rc);

            switch (rc) {
            case NGX_OK:
                break;

            case NGX_DECLINED:
                NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0,
                             "auth http server %V sent invalid server "
                             "address:\"%V\"",
                             NGX_SAFE_STR(ctx->peer.name),
                             NGX_SAFE_STR(&ctx->addr));
                /* fall through */

            default:
                ngx_mail_auth_http_error(c);
                return;
            }

            /* NGX_OK comes with the address */
            if (peer == NULL) {
                ngx_mail_auth_http_error(c);
                return;
            }

            port = ngx_atoi(ctx->port.data, ctx->port.len);
            if (port == NGX_ERROR || port < 1 || port > 65535) {
                NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0,
                             "auth http server %V sent invalid server "
                             "port:\"%V\"",
                             NGX_SAFE_STR(ctx->peer.name),
                             NGX_SAFE_STR(&ctx->port));
                ngx_mail_auth_http_error(c);
                return;
            }

            ngx_inet_set_port(peer->sockaddr, (in_port_t) port);

            len = ctx->addr.len + 1 + ctx->port.len;

            start = ngx_mail_pnalloc(c, len);
            if (start == NULL) {
                ngx_mail_auth_http_error(c);
                return;
            }

            p = ngx_safe_cpymem(start, ctx->addr.data, ctx->addr.len);
            *p++ = ':';
            ngx_memcpy(p, ctx->port.data, ctx->port.len);

            ngx_safe_str_set(&peer->name, start, len);

            ngx_mail_auth_http_proxy(c, peer);

            return;
        }

        if (rc == NGX_AGAIN ) {
            return;
        }

        /* rc == NGX_ERROR */

        NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0,
                     "auth http server %V sent invalid header in response",
                     NGX_SAFE_STR(ctx->peer.name));
        ngx_mail_auth_http_abort(c);

        return;
    }
}


static void
ngx_mail_auth_sleep_handler(ngx_event_t *rev)
{
    ngx_connection_t          *c;
    ngx_mail_session_t        *s;
    ngx_mail_core_srv_conf_t  *cscf;

    c = ngx_safe_event_connection(rev);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth sleep handler");

    s = ngx_mail_session(c);

    if (rev->timedout) {

        rev->timedout = 0;

        if (s->auth_wait) {
            s->auth_wait = 0;
            ngx_mail_auth_http_init(c);
            return;
        }

        s->mail_state = 0;
        s->auth_method = NGX_MAIL_AUTH_PLAIN;

        ngx_mail_auth_http_set_auth_state(c);

        ngx_safe_log_set_action(c->log, "in auth state");

        ngx_mail_send_conn(c);

        if (c->destroyed) {
            return;
        }

        cscf = ngx_mail_core_srv_conf(ngx_mail_session(c));

        ngx_safe_add_timer(rev, cscf->timeout);

        if (rev->ready) {
            ngx_safe_event_call(rev);
            return;
        }

        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_mail_close_connection(ngx_safe_event_connection(rev));
        }

        return;
    }

    if (rev->active) {
        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_mail_close_connection(ngx_safe_event_connection(rev));
        }
    }
}


static ngx_int_t
ngx_mail_auth_http_parse_header_line(ngx_mail_auth_http_ctx_t *ctx)
{
    u_char      c, ch;
    size_t      i, last;
    ngx_buf_t  *b;
    enum {
        sw_start = 0,
        sw_name,
        sw_space_before_value,
        sw_value,
        sw_space_after_value,
        sw_almost_done,
        sw_header_almost_done
    } state;

    b = ngx_mail_auth_http_response_of(ctx);

    state = ctx->state;

    /* offsets from b->start: i is nginx's p, last is b->last */
    last = b->last - b->start;

    for (i = b->pos - b->start; i < last; i++) {
        ch = b->start[i];

        switch (state) {

        /* first char */
        case sw_start:

            switch (ch) {
            case CR:
                ctx->header_end = i;
                state = sw_header_almost_done;
                break;
            case LF:
                ctx->header_end = i;
                goto header_done;
            default:
                state = sw_name;
                ctx->header_name_start = i;

                c = (u_char) (ch | 0x20);
                if (c >= 'a' && c <= 'z') {
                    break;
                }

                if (ch >= '0' && ch <= '9') {
                    break;
                }

                return NGX_ERROR;
            }
            break;

        /* header name */
        case sw_name:
            c = (u_char) (ch | 0x20);
            if (c >= 'a' && c <= 'z') {
                break;
            }

            if (ch == ':') {
                ctx->header_name_end = i;
                state = sw_space_before_value;
                break;
            }

            if (ch == '-') {
                break;
            }

            if (ch >= '0' && ch <= '9') {
                break;
            }

            if (ch == CR) {
                ctx->header_name_end = i;
                ctx->header_start = i;
                ctx->header_end = i;
                state = sw_almost_done;
                break;
            }

            if (ch == LF) {
                ctx->header_name_end = i;
                ctx->header_start = i;
                ctx->header_end = i;
                goto done;
            }

            return NGX_ERROR;

        /* space* before header value */
        case sw_space_before_value:
            switch (ch) {
            case ' ':
                break;
            case CR:
                ctx->header_start = i;
                ctx->header_end = i;
                state = sw_almost_done;
                break;
            case LF:
                ctx->header_start = i;
                ctx->header_end = i;
                goto done;
            default:
                ctx->header_start = i;
                state = sw_value;
                break;
            }
            break;

        /* header value */
        case sw_value:
            switch (ch) {
            case ' ':
                ctx->header_end = i;
                state = sw_space_after_value;
                break;
            case CR:
                ctx->header_end = i;
                state = sw_almost_done;
                break;
            case LF:
                ctx->header_end = i;
                goto done;
            }
            break;

        /* space* before end of header line */
        case sw_space_after_value:
            switch (ch) {
            case ' ':
                break;
            case CR:
                state = sw_almost_done;
                break;
            case LF:
                goto done;
            default:
                state = sw_value;
                break;
            }
            break;

        /* end of header line */
        case sw_almost_done:
            switch (ch) {
            case LF:
                goto done;
            default:
                return NGX_ERROR;
            }

        /* end of header */
        case sw_header_almost_done:
            switch (ch) {
            case LF:
                goto header_done;
            default:
                return NGX_ERROR;
            }
        }
    }

    ngx_safe_buf_set_data(b, i, last);
    ctx->state = state;

    return NGX_AGAIN;

done:

    ngx_safe_buf_set_data(b, i + 1, last);
    ctx->state = sw_start;

    return NGX_OK;

header_done:

    ngx_safe_buf_set_data(b, i + 1, last);
    ctx->state = sw_start;

    return NGX_DONE;
}


static void
ngx_mail_auth_http_block_read(ngx_event_t *rev)
{
    ngx_connection_t          *c;
    ngx_mail_auth_http_ctx_t  *_Nullable ctx;

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL,
                       ngx_safe_event_connection(rev)->log, 0,
                       "mail auth http block read");

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        c = ngx_safe_event_connection(rev);

        ctx = ngx_mail_auth_http_get_ctx(ngx_mail_session(c));

        /*
         * The client's read handler stays this one after the request ended
         * with an answer still being sent (s->quit, or an error); nginx then
         * closed ctx's freed peer and destroyed its freed pool. The request
         * is over: close the client.
         */
        if (ctx == NULL) {
            ngx_mail_close_connection(c);
            return;
        }

        ngx_mail_auth_http_abort(c);
    }
}


static void
ngx_mail_auth_http_dummy_handler(ngx_event_t *ev)
{
    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL,
                       ngx_safe_event_connection(ev)->log, 0,
                       "mail auth http dummy handler");
}


static ngx_buf_t *_Nullable
ngx_mail_auth_http_create_request(ngx_pool_t *pool, ngx_connection_t *c)
{
    u_char                    *p;
    size_t                     len, n;
    ngx_uint_t                 clear_passwd;
    ngx_buf_t                 *b;
    ngx_str_t                  login, passwd, method;
    ngx_mail_session_t        *s;
    ngx_proxy_protocol_t      *_Nullable pp;
#if (NGX_MAIL_SSL)
    ngx_str_t                  protocol, cipher, verify, subject, issuer,
                               serial, fingerprint, raw_cert, cert;
    ngx_mail_ssl_conf_t       *sslcf;
#endif
    ngx_mail_core_srv_conf_t  *cscf;
    ngx_mail_auth_http_conf_t *ahcf;

    clear_passwd = 0;

    s = ngx_mail_session(c);
    ahcf = ngx_mail_auth_http_conf(s);

    if (ngx_mail_auth_http_escape(pool, &s->login, &login) != NGX_OK) {
        return NULL;
    }

    if (ngx_mail_auth_http_escape(pool, &s->passwd, &passwd) != NGX_OK) {
        return NULL;
    }

#if (NGX_MAIL_SSL)

    if (c->ssl) {

        if (ngx_ssl_get_protocol(c, pool, &protocol) != NGX_OK) {
            return NULL;
        }

        protocol.len = ngx_strlen(protocol.data);

        if (ngx_ssl_get_cipher_name(c, pool, &cipher) != NGX_OK) {
            return NULL;
        }

        cipher.len = ngx_strlen(cipher.data);

    } else {
        ngx_str_null(&protocol);
        ngx_str_null(&cipher);
    }

    sslcf = ngx_mail_get_module_srv_conf(s, ngx_mail_ssl_module);

    if (c->ssl && sslcf->verify) {

        /* certificate details */

        if (ngx_ssl_get_client_verify(c, pool, &verify) != NGX_OK) {
            return NULL;
        }

        if (ngx_ssl_get_subject_dn(c, pool, &subject) != NGX_OK) {
            return NULL;
        }

        if (ngx_ssl_get_issuer_dn(c, pool, &issuer) != NGX_OK) {
            return NULL;
        }

        if (ngx_ssl_get_serial_number(c, pool, &serial) != NGX_OK) {
            return NULL;
        }

        if (ngx_ssl_get_fingerprint(c, pool, &fingerprint) != NGX_OK) {
            return NULL;
        }

        if (ahcf->pass_client_cert) {

            /* certificate itself, if configured */

            if (ngx_ssl_get_raw_certificate(c, pool, &raw_cert) != NGX_OK) {
                return NULL;
            }

            if (ngx_mail_auth_http_escape(pool, &raw_cert, &cert) != NGX_OK) {
                return NULL;
            }

        } else {
            ngx_str_null(&cert);
        }

    } else {
        ngx_str_null(&verify);
        ngx_str_null(&subject);
        ngx_str_null(&issuer);
        ngx_str_null(&serial);
        ngx_str_null(&fingerprint);
        ngx_str_null(&cert);
    }

#endif

    cscf = ngx_mail_core_srv_conf(s);

    method = ngx_mail_auth_http_method_name(s->auth_method);

    pp = ngx_safe_connection_proxy_protocol(c);

    len = sizeof("GET ") - 1 + ahcf->uri.len + sizeof(" HTTP/1.0" CRLF) - 1
          + sizeof("Host: ") - 1 + ahcf->host_header.len + sizeof(CRLF) - 1
          + sizeof("Auth-Method: ") - 1
                + method.len
                + sizeof(CRLF) - 1
          + sizeof("Auth-User: ") - 1 + login.len + sizeof(CRLF) - 1
          + sizeof("Auth-Pass: ") - 1 + passwd.len + sizeof(CRLF) - 1
          + sizeof("Auth-Salt: ") - 1 + s->salt.len
          + sizeof("Auth-Protocol: ") - 1 + cscf->protocol->name.len
                + sizeof(CRLF) - 1
          + sizeof("Auth-Login-Attempt: ") - 1 + NGX_INT_T_LEN
                + sizeof(CRLF) - 1
          + sizeof("Client-IP: ") - 1 + c->addr_text.len
                + sizeof(CRLF) - 1
          + sizeof("Client-Host: ") - 1 + s->host.len + sizeof(CRLF) - 1
          + ahcf->header.len
          + sizeof(CRLF) - 1;

    if (pp) {
        len += sizeof("Proxy-Protocol-Addr: ") - 1
                     + pp->src_addr.len + sizeof(CRLF) - 1
               + sizeof("Proxy-Protocol-Port: ") - 1
                     + sizeof("65535") - 1 + sizeof(CRLF) - 1
               + sizeof("Proxy-Protocol-Server-Addr: ") - 1
                     + pp->dst_addr.len + sizeof(CRLF) - 1
               + sizeof("Proxy-Protocol-Server-Port: ") - 1
                     + sizeof("65535") - 1 + sizeof(CRLF) - 1;
    }

    if (s->auth_method == NGX_MAIL_AUTH_NONE) {
        len += sizeof("Auth-SMTP-Helo: ") - 1 + s->smtp_helo.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SMTP-From: ") - 1 + s->smtp_from.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SMTP-To: ") - 1 + s->smtp_to.len
                     + sizeof(CRLF) - 1;
    }

#if (NGX_MAIL_SSL)

    if (c->ssl) {
        len += sizeof("Auth-SSL: on" CRLF) - 1
               + sizeof("Auth-SSL-Protocol: ") - 1 + protocol.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SSL-Cipher: ") - 1 + cipher.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SSL-Verify: ") - 1 + verify.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SSL-Subject: ") - 1 + subject.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SSL-Issuer: ") - 1 + issuer.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SSL-Serial: ") - 1 + serial.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SSL-Fingerprint: ") - 1 + fingerprint.len
                     + sizeof(CRLF) - 1
               + sizeof("Auth-SSL-Cert: ") - 1 + cert.len
                     + sizeof(CRLF) - 1;
    }

#endif

    b = ngx_create_temp_buf(pool, len);
    if (b == NULL) {
        return NULL;
    }

    /* p is nginx's b->last, made from start so each write is bounded by end */
    p = b->start;

    p = ngx_safe_cpymem(p, "GET ", sizeof("GET ") - 1);
    p = ngx_safe_cpymem(p, ahcf->uri.data, ahcf->uri.len);
    p = ngx_safe_cpymem(p, " HTTP/1.0" CRLF, sizeof(" HTTP/1.0" CRLF) - 1);

    p = ngx_safe_cpymem(p, "Host: ", sizeof("Host: ") - 1);
    p = ngx_safe_cpymem(p, ahcf->host_header.data, ahcf->host_header.len);
    *p++ = CR; *p++ = LF;

    p = ngx_safe_cpymem(p, "Auth-Method: ", sizeof("Auth-Method: ") - 1);
    p = ngx_safe_cpymem(p, method.data, method.len);
    *p++ = CR; *p++ = LF;

    p = ngx_safe_cpymem(p, "Auth-User: ", sizeof("Auth-User: ") - 1);
    p = ngx_safe_cpymem(p, login.data, login.len);
    *p++ = CR; *p++ = LF;

    p = ngx_safe_cpymem(p, "Auth-Pass: ", sizeof("Auth-Pass: ") - 1);
    p = ngx_safe_cpymem(p, passwd.data, passwd.len);
    *p++ = CR; *p++ = LF;

    if ((s->auth_method == NGX_MAIL_AUTH_APOP
         || s->auth_method == NGX_MAIL_AUTH_CRAM_MD5)
        && s->salt.len)
    {
        p = ngx_safe_cpymem(p, "Auth-Salt: ", sizeof("Auth-Salt: ") - 1);
        p = ngx_safe_cpymem(p, s->salt.data, s->salt.len);

        clear_passwd = 1;
    }

    p = ngx_safe_cpymem(p, "Auth-Protocol: ", sizeof("Auth-Protocol: ") - 1);
    p = ngx_safe_cpymem(p, cscf->protocol->name.data, cscf->protocol->name.len);
    *p++ = CR; *p++ = LF;

    NGX_SAFE_SNPRINTF(&n, p, b->end - p, "Auth-Login-Attempt: %ui" CRLF,
                      NGX_SAFE_UINT(s->login_attempt));
    p += n;

    p = ngx_safe_cpymem(p, "Client-IP: ", sizeof("Client-IP: ") - 1);
    p = ngx_safe_cpymem(p, c->addr_text.data, c->addr_text.len);
    *p++ = CR; *p++ = LF;

    if (s->host.len) {
        p = ngx_safe_cpymem(p, "Client-Host: ", sizeof("Client-Host: ") - 1);
        p = ngx_safe_cpymem(p, s->host.data, s->host.len);
        *p++ = CR; *p++ = LF;
    }

    if (pp) {
        p = ngx_safe_cpymem(p, "Proxy-Protocol-Addr: ",
                            sizeof("Proxy-Protocol-Addr: ") - 1);
        p = ngx_safe_cpymem(p, pp->src_addr.data, pp->src_addr.len);
        *p++ = CR; *p++ = LF;

        NGX_SAFE_SNPRINTF(&n, p, b->end - p, "Proxy-Protocol-Port: %d" CRLF,
                          NGX_SAFE_CINT(pp->src_port));
        p += n;

        p = ngx_safe_cpymem(p, "Proxy-Protocol-Server-Addr: ",
                            sizeof("Proxy-Protocol-Server-Addr: ") - 1);
        p = ngx_safe_cpymem(p, pp->dst_addr.data, pp->dst_addr.len);
        *p++ = CR; *p++ = LF;

        NGX_SAFE_SNPRINTF(&n, p, b->end - p,
                          "Proxy-Protocol-Server-Port: %d" CRLF,
                          NGX_SAFE_CINT(pp->dst_port));
        p += n;
    }

    if (s->auth_method == NGX_MAIL_AUTH_NONE) {

        /* HELO, MAIL FROM, and RCPT TO can't contain CRLF, no need to escape */

        p = ngx_safe_cpymem(p, "Auth-SMTP-Helo: ",
                            sizeof("Auth-SMTP-Helo: ") - 1);
        p = ngx_safe_cpymem(p, s->smtp_helo.data, s->smtp_helo.len);
        *p++ = CR; *p++ = LF;

        p = ngx_safe_cpymem(p, "Auth-SMTP-From: ",
                            sizeof("Auth-SMTP-From: ") - 1);
        p = ngx_safe_cpymem(p, s->smtp_from.data, s->smtp_from.len);
        *p++ = CR; *p++ = LF;

        p = ngx_safe_cpymem(p, "Auth-SMTP-To: ", sizeof("Auth-SMTP-To: ") - 1);
        p = ngx_safe_cpymem(p, s->smtp_to.data, s->smtp_to.len);
        *p++ = CR; *p++ = LF;

    }

#if (NGX_MAIL_SSL)

    if (c->ssl) {
        p = ngx_safe_cpymem(p, "Auth-SSL: on" CRLF,
                             sizeof("Auth-SSL: on" CRLF) - 1);

        if (protocol.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Protocol: ",
                                 sizeof("Auth-SSL-Protocol: ") - 1);
            p = ngx_safe_cpymem(p, protocol.data, protocol.len);
            *p++ = CR; *p++ = LF;
        }

        if (cipher.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Cipher: ",
                                 sizeof("Auth-SSL-Cipher: ") - 1);
            p = ngx_safe_cpymem(p, cipher.data, cipher.len);
            *p++ = CR; *p++ = LF;
        }

        if (verify.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Verify: ",
                                 sizeof("Auth-SSL-Verify: ") - 1);
            p = ngx_safe_cpymem(p, verify.data, verify.len);
            *p++ = CR; *p++ = LF;
        }

        if (subject.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Subject: ",
                                 sizeof("Auth-SSL-Subject: ") - 1);
            p = ngx_safe_cpymem(p, subject.data, subject.len);
            *p++ = CR; *p++ = LF;
        }

        if (issuer.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Issuer: ",
                                 sizeof("Auth-SSL-Issuer: ") - 1);
            p = ngx_safe_cpymem(p, issuer.data, issuer.len);
            *p++ = CR; *p++ = LF;
        }

        if (serial.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Serial: ",
                                 sizeof("Auth-SSL-Serial: ") - 1);
            p = ngx_safe_cpymem(p, serial.data, serial.len);
            *p++ = CR; *p++ = LF;
        }

        if (fingerprint.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Fingerprint: ",
                                 sizeof("Auth-SSL-Fingerprint: ") - 1);
            p = ngx_safe_cpymem(p, fingerprint.data, fingerprint.len);
            *p++ = CR; *p++ = LF;
        }

        if (cert.len) {
            p = ngx_safe_cpymem(p, "Auth-SSL-Cert: ",
                                 sizeof("Auth-SSL-Cert: ") - 1);
            p = ngx_safe_cpymem(p, cert.data, cert.len);
            *p++ = CR; *p++ = LF;
        }
    }

#endif

    if (ahcf->header.len) {
        p = ngx_safe_cpymem(p, ahcf->header.data, ahcf->header.len);
    }

    /* add "\r\n" at the header end */
    *p++ = CR; *p++ = LF;

    ngx_safe_buf_set_data(b, 0, p - b->start);

#if (NGX_DEBUG_MAIL_PASSWD)
    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth http header:%N\"%*s\"",
                       NGX_SAFE_BYTES(b->pos, (size_t) (b->last - b->pos)));
#endif

    /* last: a call that changes s ends the borrows the request is built from */
    if (clear_passwd) {
        ngx_mail_str_null(&s->passwd);
    }

    return b;
}


static ngx_int_t
ngx_mail_auth_http_escape(ngx_pool_t *pool, const ngx_str_t *text, ngx_str_t *escaped)
{
    u_char     *p;
    size_t      len;
    uintptr_t   n;

    n = ngx_escape_uri(NULL, text->data, text->len, NGX_ESCAPE_MAIL_AUTH);

    if (n == 0) {
        *escaped = *text;
        return NGX_OK;
    }

    len = text->len + n * 2;

    p = ngx_pnalloc(pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    (void) ngx_escape_uri(p, text->data, text->len, NGX_ESCAPE_MAIL_AUTH);

    ngx_safe_str_set(escaped, p, len);

    return NGX_OK;
}


/* the configuration file's name, a NUL-terminated block of the cycle */
static u_char *
ngx_mail_auth_http_conf_file(const ngx_conf_t *cf)
{
    return cf->conf_file->file.name.data;
}


__unsafe static const char *__null_terminated
ngx_mail_auth_http_file(ngx_mail_auth_http_conf_t *ahcf)
{
    return __unsafe_forge_null_terminated(const char *, ahcf->file);
}


/* a new conf in the configuration pool (the pool-block rule refuses its
   _Unchecked fields) */
__unsafe static ngx_mail_auth_http_conf_t *_Nullable
ngx_mail_auth_http_conf_alloc(ngx_conf_t *cf)
{
    return ngx_pcalloc(cf->pool, sizeof(ngx_mail_auth_http_conf_t));
}


static ngx_array_t *_Nullable
ngx_mail_auth_http_headers(ngx_mail_auth_http_conf_t *ahcf)
{
    __unsafe {
        return ahcf->headers;
    }
}


static void *_Nullable
ngx_mail_auth_http_create_conf(ngx_conf_t *cf)
{
    ngx_mail_auth_http_conf_t  *ahcf;

    ahcf = ngx_mail_auth_http_conf_alloc(cf);
    if (ahcf == NULL) {
        return NULL;
    }

    ahcf->timeout = NGX_CONF_UNSET_MSEC;
    ahcf->pass_client_cert = NGX_CONF_UNSET;

    ahcf->file = ngx_mail_auth_http_conf_file(cf);
    ahcf->line = cf->conf_file->line;

    return ngx_mail_auth_http_conf_of_to_void(ahcf);
}


static char *_Nullable
ngx_mail_auth_http_merge_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_mail_auth_http_conf_t *prev = ngx_mail_auth_http_conf_of(parent);
    ngx_mail_auth_http_conf_t *conf = ngx_mail_auth_http_conf_of(child);

    u_char           *p, *start;
    size_t            len;
    ngx_uint_t        i, nelts;
    ngx_array_t      *_Nullable headers;
    ngx_table_elt_t  *header;

    if (conf->peer == NULL) {
        conf->peer = prev->peer;
        conf->host_header = prev->host_header;
        conf->uri = prev->uri;

        if (conf->peer == NULL) {
            NGX_SAFE_LOG(NGX_LOG_EMERG, cf->log, 0,
                         "no \"auth_http\" is defined for server in %s:%ui",
                         NGX_SAFE_CSTR(ngx_mail_auth_http_file(conf)),
                         NGX_SAFE_UINT(conf->line));

            return ngx_safe_conf_error();
        }
    }

    ngx_conf_merge_msec_value(conf->timeout, prev->timeout, 60000);

    ngx_conf_merge_value(conf->pass_client_cert, prev->pass_client_cert, 0);

    if (conf->headers == NULL) {
        conf->headers = prev->headers;
        conf->header = prev->header;
    }

    headers = ngx_mail_auth_http_headers(conf);

    if (headers && conf->header.len == 0) {
        len = 0;
        header = ngx_safe_table_elt_array_elts(headers);
        nelts = headers->nelts;
        for (i = 0; i < nelts; i++) {
            len += header[i].key.len + 2 + header[i].value.len + 2;
        }

        start =ngx_pnalloc(cf->pool, len);
        if (start == NULL) {
            return ngx_safe_conf_error();
        }

        p = start;

        for (i = 0; i < nelts; i++) {
            p = ngx_safe_cpymem(p, header[i].key.data, header[i].key.len);
            *p++ = ':'; *p++ = ' ';
            p = ngx_safe_cpymem(p, header[i].value.data, header[i].value.len);
            *p++ = CR; *p++ = LF;
        }

        ngx_safe_str_set(&conf->header, start, len);
    }

    return NGX_CONF_OK;
}


/* ngx_parse_url's error, a string literal, and its addresses, blocks of the
   configuration pool */
__unsafe static const char *__null_terminated _Nullable
ngx_mail_auth_http_url_err(ngx_url_t *u)
{
    return __unsafe_forge_null_terminated(const char *, u->err);
}


static char *_Nullable
ngx_mail_auth_http(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_mail_auth_http_conf_t *ahcf = ngx_mail_auth_http_conf_of(conf);

    ngx_str_t   *value;
    ngx_url_t    u = { 0 };
    const char  *__null_terminated _Nullable err;

    value = ngx_safe_conf_args(cf);

    u.url = value[1];
    u.default_port = 80;
    u.uri_part = 1;

    /* nginx's strncmp stops at the NUL a directive's word ends with */
    if (u.url.len >= 7 && ngx_memcmp(u.url.data, "http://", 7) == 0) {
        ngx_safe_str_set(&u.url, u.url.data + 7, u.url.len - 7);
    }

    if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
        err = ngx_mail_auth_http_url_err(&u);

        if (err) {
            NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                              "%s in auth_http \"%V\"", NGX_SAFE_CSTR(err),
                              NGX_SAFE_STR(&u.url));
        }

        return ngx_safe_conf_error();
    }

    ahcf->peer = u.addrs;

    if (u.family != AF_UNIX) {
        ahcf->host_header = u.host;

    } else {
        ahcf->host_header = ngx_mail_auth_http_localhost;
    }

    ahcf->uri = u.uri;

    if (ahcf->uri.len == 0) {
        ahcf->uri = ngx_mail_auth_http_root;
    }

    return NGX_CONF_OK;
}


/* the conf's array of headers, made in the configuration pool */
static ngx_int_t
ngx_mail_auth_http_headers_init(ngx_conf_t *cf, ngx_mail_auth_http_conf_t *ahcf)
{
    if (ahcf->headers == NULL) {
        ahcf->headers = ngx_array_create(cf->pool, 1,
                                         sizeof(ngx_table_elt_t));
        if (ahcf->headers == NULL) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static char *_Nullable
ngx_mail_auth_http_header(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_mail_auth_http_conf_t *ahcf = ngx_mail_auth_http_conf_of(conf);

    ngx_str_t        *value;
    ngx_array_t      *_Nullable headers;
    ngx_table_elt_t  *_Nullable header;

    if (ngx_mail_auth_http_headers_init(cf, ahcf) != NGX_OK) {
        return ngx_safe_conf_error();
    }

    headers = ngx_mail_auth_http_headers(ahcf);
    if (headers == NULL) {
        return ngx_safe_conf_error();
    }

    header = ngx_safe_table_elt_array_push(headers);
    if (header == NULL) {
        return ngx_safe_conf_error();
    }

    value = ngx_safe_conf_args(cf);

    header->key = value[1];
    header->value = value[2];

    return NGX_CONF_OK;
}
