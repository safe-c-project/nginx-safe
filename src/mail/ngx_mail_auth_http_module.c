
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_event_connect.h>
#include <ngx_mail.h>
#include <ngx_safe_c.h>


/*
 * The conf is a block of the configuration pool, and peer, headers and file
 * point at blocks of that pool, which outlives every session. The checker
 * cannot follow the configuration's lifetime, so they are _Unchecked and read
 * only in the __unsafe functions below.
 */
typedef struct {
    ngx_addr_t                     *_Unchecked peer;

    ngx_msec_t                      timeout;
    ngx_flag_t                      pass_client_cert;

    ngx_str_t                       host_header;
    ngx_str_t                       uri;
    ngx_str_t                       header;

    ngx_array_t                    *_Unchecked _Nullable headers;

    /* the configuration file's name, read only by a log message */
    u_char                         *_Unchecked _Nullable file;
    ngx_uint_t                      line;
} ngx_mail_auth_http_conf_t;


/* len bytes of the response buffer from start */
typedef struct {
    size_t                          start;
    size_t                          len;
} ngx_mail_auth_http_span_t;


/*
 * ctx is a block of its own pool, ctx->pool, and holds only numbers and
 * blocks of that pool. Offsets are from response->start: the response buffer
 * is never moved or compacted, so an offset found by one read stays good in
 * the next.
 */
typedef struct {
    ngx_buf_t                      *_In_pool request;
    ngx_buf_t                      *_In_pool response;
    ngx_peer_connection_t          *_In_pool peer;

    /* nginx kept the next parse step as a handler pointer */
    ngx_uint_t                      in_headers;

    ngx_uint_t                      state;

    size_t                          header_name_start;
    size_t                          header_name_end;
    size_t                          header_start;
    size_t                          header_end;

    /*
     * Auth-Status, Auth-Server, Auth-Port and Auth-Error-Code values; nginx
     * built the client's error reply as each Auth-Status came, and now it is
     * built once all headers are read, the same bytes
     */
    ngx_uint_t                      failed;
    ngx_mail_auth_http_span_t       errmsg;
    ngx_mail_auth_http_span_t       addr;
    ngx_mail_auth_http_span_t       port;
    ngx_mail_auth_http_span_t       errcode;

    time_t                          sleep;

    ngx_pool_t                     *_In_pool pool;
} ngx_mail_auth_http_ctx_t;


static void ngx_mail_auth_http_write_handler(ngx_event_t *wev);
static void ngx_mail_auth_http_read_handler(ngx_event_t *rev);
static void ngx_mail_auth_http_ignore_status_line(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *_Owned ctx);
static void ngx_mail_auth_http_process_headers(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *_Owned ctx);
static ngx_int_t ngx_mail_auth_http_parse_status_line(
    ngx_mail_auth_http_ctx_t *ctx);
static void ngx_mail_auth_sleep_handler(ngx_event_t *rev);
static ngx_int_t ngx_mail_auth_http_parse_header_line(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *ctx);
static void ngx_mail_auth_http_block_read(ngx_event_t *rev);
static void ngx_mail_auth_http_block_write(ngx_event_t *wev);
static void ngx_mail_auth_http_dummy_handler(ngx_event_t *ev);
static ngx_buf_t *_Nullable _In_pool_of(pool) ngx_mail_auth_http_create_request(
    ngx_mail_session_t *s, ngx_pool_t *pool,
    const ngx_mail_auth_http_conf_t *ahcf);
static ngx_int_t ngx_mail_auth_http_escape(ngx_pool_t *pool, ngx_str_t *text,
    ngx_str_t *escaped);

static void *_Nullable ngx_mail_auth_http_create_conf(ngx_conf_t *cf);
static char *_Nullable ngx_mail_auth_http_merge_conf(ngx_conf_t *cf,
    void *parent, void *child);
static char *_Nullable ngx_mail_auth_http(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *_Nullable ngx_mail_auth_http_header(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);


#include "ngx_mail_auth_http_module_tables.h"


/*
 * Safe C: what the checker cannot follow is in the small __unsafe functions
 * below, each with the reason. -Wunused-unsafe is off for them: with
 * ownership checking off some bodies need nothing unsafe.
 *
 * The ctx is owned by whoever holds it: the session keeps it in s->ctx while
 * nginx waits for an event, a handler takes it out (ngx_mail_auth_http_ctx_take)
 * and either puts it back or frees it, so the checker refuses any use of ctx,
 * or of the response bytes it holds, after ngx_mail_auth_http_ctx_free.
 *
 * nginx's connection, event and log structs have no types file rules, so
 * what the module does with them is in the functions below; each takes the
 * session, whose connection lives until nginx closes it.
 */
#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif

/*
 * s->ctx is a void ** array indexed by each module's ctx_index. The pointer
 * stays in s->ctx (nginx's ngx_mail_get_module_ctx reads it there); the
 * handler that takes it puts it back or frees it before nginx can call
 * another of the module's handlers.
 */
__unsafe static ngx_mail_auth_http_ctx_t *_Owned
ngx_mail_auth_http_ctx_take(ngx_mail_session_t *s)
{
    return ((void **__unsafe_indexable) s->ctx)
               [ngx_mail_auth_http_module.ctx_index];
}


__unsafe static void
ngx_mail_auth_http_ctx_put(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *_Owned ctx)
{
    ((void **__unsafe_indexable) s->ctx)
        [ngx_mail_auth_http_module.ctx_index] = ctx;
}


/* ctx is the first block of its own pool, ctx->pool */
__unsafe static ngx_mail_auth_http_ctx_t *_Owned _Nullable
ngx_mail_auth_http_ctx_create(ngx_mail_session_t *s)
{
    ngx_pool_t                *pool;
    ngx_mail_auth_http_ctx_t  *ctx;

    pool = ngx_create_pool(2048, s->connection->log);
    if (pool == NULL) {
        return NULL;
    }

    ctx = ngx_pcalloc(pool, sizeof(ngx_mail_auth_http_ctx_t));
    if (ctx == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    ctx->pool = pool;

    return ctx;
}


/* destroying the pool frees ctx too */
__unsafe static void
ngx_mail_auth_http_ctx_free(ngx_mail_auth_http_ctx_t *_Owned ctx)
{
    ngx_destroy_pool(ctx->pool);
}


/* s->srv_conf is a void ** array indexed by each module's ctx_index */
__unsafe static ngx_mail_auth_http_conf_t *
ngx_mail_auth_http_conf(ngx_mail_session_t *s)
{
    return ((void **__unsafe_indexable) s->srv_conf)
               [ngx_mail_auth_http_module.ctx_index];
}


/* an event's data is its connection, and a mail connection's data its session */
__unsafe static ngx_connection_t *
ngx_mail_auth_http_event_connection(ngx_event_t *ev)
{
    return ev->data;
}


__unsafe static ngx_mail_session_t *
ngx_mail_auth_http_session(ngx_connection_t *c)
{
    return c->data;
}


/* the client connection's pool, which holds the session */
__unsafe static ngx_pool_t *
ngx_mail_auth_http_client_pool(ngx_mail_session_t *s)
{
    return s->connection->pool;
}


/* the log keeps action as char *, but only reads it */
__unsafe static void
ngx_mail_auth_http_log_action(ngx_mail_session_t *s, const char *action)
{
    s->connection->log->action = __unsafe_forge_single(char *, action);
}


/* what the request reports about the client and the protocol */
typedef struct {
    ngx_str_t                       addr_text;
    ngx_str_t                       protocol;
    ngx_uint_t                      proxy_protocol;
    ngx_str_t                       src_addr;
    ngx_str_t                       dst_addr;
    ngx_uint_t                      src_port;
    ngx_uint_t                      dst_port;
} ngx_mail_auth_http_client_t;


__unsafe static void
ngx_mail_auth_http_client_info(ngx_mail_session_t *s,
    ngx_mail_auth_http_client_t *ci)
{
    ngx_connection_t          *c;
    ngx_mail_core_srv_conf_t  *__single cscf;

    c = s->connection;
    cscf = ((void **__unsafe_indexable) s->srv_conf)
               [ngx_mail_core_module.ctx_index];

    ci->addr_text = c->addr_text;
    ci->protocol = cscf->protocol->name;
    ci->proxy_protocol = (c->proxy_protocol != NULL);

    if (c->proxy_protocol) {
        ci->src_addr = c->proxy_protocol->src_addr;
        ci->dst_addr = c->proxy_protocol->dst_addr;
        ci->src_port = c->proxy_protocol->src_port;
        ci->dst_port = c->proxy_protocol->dst_port;
    }
}


/* ngx_send and ngx_recv go through ngx_io, a global the event module sets
   once at start */
__unsafe static ssize_t
ngx_mail_auth_http_send_bytes(ngx_connection_t *c,
    u_char *__counted_by(size) buf, size_t size)
{
    return ngx_send(c, buf, size);
}


__unsafe static ssize_t
ngx_mail_auth_http_recv_bytes(ngx_connection_t *c,
    u_char *__counted_by(size) buf, size_t size)
{
    return ngx_recv(c, buf, size);
}


/* ngx_escape_uri counts the bytes to escape when dst is null */
__unsafe static uintptr_t
ngx_mail_auth_http_escape_count(ngx_str_t *text)
{
    return ngx_escape_uri(NULL, text->data, text->len, NGX_ESCAPE_MAIL_AUTH);
}


/* dst holds text->len plus two bytes for each byte the count above found,
   which is what ngx_escape_uri writes */
__unsafe static void
ngx_mail_auth_http_escape_to(u_char *__counted_by(size) dst, size_t size,
    ngx_str_t *text)
{
    (void) ngx_escape_uri(dst, text->data, text->len, NGX_ESCAPE_MAIL_AUTH);
}


/* the number in decimal into the size bytes at buf; returns its length */
__unsafe static size_t
ngx_mail_auth_http_put_uint(u_char *__counted_by(size) buf, size_t size,
    ngx_uint_t n)
{
    return ngx_snprintf(buf, size, "%ui", n) - buf;
}


/*
 * ngx_str_t has no pool mark, so storing a block of a pool in one is not
 * followed; every string set here is a block of the pool that holds the
 * string's struct (the session's connection pool, the configuration pool),
 * or a view of the ctx's response buffer in a local that ctx outlives
 */
__unsafe static void
ngx_mail_auth_http_str_set(ngx_str_t *s, u_char *__counted_by(len) data,
    size_t len)
{
    s->len = len;
    s->data = data;
}


/*
 * the peer to connect to is the auth_http directive's address (configuration
 * memory, see the conf struct); the log is the client connection's, which
 * outlives the auth_http connection
 */
__unsafe static ngx_peer_connection_t *_Nullable _In_pool_of(ctx)
ngx_mail_auth_http_peer_create(ngx_mail_auth_http_ctx_t *ctx,
    const ngx_mail_auth_http_conf_t *ahcf, ngx_mail_session_t *s)
{
    ngx_peer_connection_t  *peer;

    /* nginx kept the peer inside ctx; it is a block of the same pool */
    peer = ngx_pcalloc(ctx->pool, sizeof(ngx_peer_connection_t));
    if (peer == NULL) {
        return NULL;
    }

    peer->sockaddr = ahcf->peer->sockaddr;
    peer->socklen = ahcf->peer->socklen;
    peer->name = &ahcf->peer->name;
    peer->get = ngx_event_get_peer;
    peer->log = s->connection->log;
    peer->log_error = NGX_ERROR_ERR;

    return peer;
}


/*
 * the connected auth_http connection points back at the session and uses
 * its pool; the client's events wait while the auth_http events run the
 * request. Returns the auth_http connection's write event.
 */
__unsafe static ngx_event_t *
ngx_mail_auth_http_peer_connected(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *ctx, ngx_msec_t timeout)
{
    ngx_connection_t  *pc;

    pc = ctx->peer->connection;

    pc->data = s;
    pc->pool = s->connection->pool;

    s->connection->read->handler = ngx_mail_auth_http_block_read;
    s->connection->write->handler = ngx_mail_auth_http_block_write;
    pc->read->handler = ngx_mail_auth_http_read_handler;
    pc->write->handler = ngx_mail_auth_http_write_handler;

    ngx_add_timer(pc->read, timeout);
    ngx_add_timer(pc->write, timeout);

    return pc->write;
}


/* closes the auth_http connection, if there is one; it frees the connection */
__unsafe static void
ngx_mail_auth_http_peer_close(ngx_mail_auth_http_ctx_t *ctx)
{
    if (ctx->peer->connection) {
        ngx_close_connection(ctx->peer->connection);
    }
}


/* the request is sent: wait for the response only */
__unsafe static ngx_int_t
ngx_mail_auth_http_write_done(ngx_event_t *wev)
{
    wev->handler = ngx_mail_auth_http_dummy_handler;

    if (wev->timer_set) {
        ngx_del_timer(wev);
    }

    return ngx_handle_write_event(wev, 0);
}


/* nginx's timers are a global tree */
__unsafe static void
ngx_mail_auth_http_add_timer(ngx_event_t *ev, ngx_msec_t timer)
{
    ngx_add_timer(ev, timer);
}


/*
 * the calls below may close the client connection, which frees the pool the
 * session is in; each is the last use of s by its caller
 */
__unsafe static void
ngx_mail_auth_http_internal_error(ngx_mail_session_t *s)
{
    ngx_mail_session_internal_server_error(s);
}


__unsafe static void
ngx_mail_auth_http_client_send(ngx_mail_session_t *s)
{
    ngx_mail_send(s->connection->write);
}


__unsafe static void
ngx_mail_auth_http_close_client(ngx_connection_t *c)
{
    ngx_mail_close_connection(c);
}


/* ngx_mail_proxy_init keeps s and peer, blocks of the client's pool */
__unsafe static void
ngx_mail_auth_http_proxy_init(ngx_mail_session_t *s, ngx_addr_t *peer)
{
    ngx_mail_proxy_init(s, peer);
}


/* the client's reply goes out by nginx's mail send handler */
__unsafe static void
ngx_mail_auth_http_client_write_send(ngx_mail_session_t *s)
{
    s->connection->write->handler = ngx_mail_send;
}


/* the client waits timer seconds (Auth-Wait) before the sleep handler runs */
__unsafe static void
ngx_mail_auth_http_client_sleep(ngx_mail_session_t *s, time_t timer)
{
    ngx_add_timer(s->connection->read, (ngx_msec_t) (timer * 1000));

    s->connection->read->handler = ngx_mail_auth_sleep_handler;
}


/* back to the protocol's auth state; returns the protocol's timeout */
__unsafe static ngx_msec_t
ngx_mail_auth_http_back_to_auth(ngx_event_t *rev, ngx_mail_session_t *s)
{
    ngx_mail_core_srv_conf_t  *__single cscf;

    cscf = ((void **__unsafe_indexable) s->srv_conf)
               [ngx_mail_core_module.ctx_index];

    rev->handler = cscf->protocol->auth_state;

    return cscf->timeout;
}


__unsafe static void
ngx_mail_auth_http_call_handler(ngx_event_t *ev)
{
    ev->handler(ev);
}


/* an ngx_addr_t of the client's pool; sockaddr and name are blocks of it */
__unsafe static ngx_addr_t *_Nullable
ngx_mail_auth_http_addr_alloc(ngx_pool_t *pool)
{
    return ngx_pcalloc(pool, sizeof(ngx_addr_t));
}


__unsafe static void
ngx_mail_auth_http_addr_finish(ngx_addr_t *peer, in_port_t port,
    u_char *__counted_by(len) name, size_t len)
{
    ngx_inet_set_port(peer->sockaddr, port);

    peer->name.len = len;
    peer->name.data = name;
}


/*
 * ngx_log_error is variadic and reads its arguments by nginx's own format
 * codes, so checked code never passes it a format: it passes a message id,
 * and the helper picks the format, whose conversions match the arguments it
 * adds. The auth_http connection logs to the client's log (peer->log).
 */
typedef enum {
    NGX_MAIL_AUTH_HTTP_MSG_TIMED_OUT = 0,
    NGX_MAIL_AUTH_HTTP_MSG_INVALID_RESPONSE,
    NGX_MAIL_AUTH_HTTP_MSG_NO_SERVER,
    NGX_MAIL_AUTH_HTTP_MSG_NO_PASSWORD,
    NGX_MAIL_AUTH_HTTP_MSG_INVALID_ADDR,
    NGX_MAIL_AUTH_HTTP_MSG_INVALID_PORT,
    NGX_MAIL_AUTH_HTTP_MSG_INVALID_HEADER,
    NGX_MAIL_AUTH_HTTP_MSG_LOGIN_FAILED
} ngx_mail_auth_http_msg_e;


__unsafe static void
ngx_mail_auth_http_log(ngx_mail_session_t *s, ngx_mail_auth_http_ctx_t *ctx,
    ngx_mail_auth_http_msg_e msg, ngx_mail_auth_http_span_t *_Nullable span)
{
    ngx_log_t  *log;
    ngx_str_t  *name, value, *arg;

    log = s->connection->log;
    name = ctx->peer->name;

    /* the span (a header value) is read in the response buffer here */
    arg = NULL;

    if (span) {
        value.len = span->len;
        value.data = ctx->response->start + span->start;
        arg = &value;
    }

    switch (msg) {

    case NGX_MAIL_AUTH_HTTP_MSG_TIMED_OUT:
        ngx_log_error(NGX_LOG_ERR, log, NGX_ETIMEDOUT,
                      "auth http server %V timed out", name);
        break;

    case NGX_MAIL_AUTH_HTTP_MSG_INVALID_RESPONSE:
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "auth http server %V sent invalid response", name);
        break;

    case NGX_MAIL_AUTH_HTTP_MSG_NO_SERVER:
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "auth http server %V did not send server or port",
                      name);
        break;

    case NGX_MAIL_AUTH_HTTP_MSG_NO_PASSWORD:
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "auth http server %V did not send password", name);
        break;

    case NGX_MAIL_AUTH_HTTP_MSG_INVALID_ADDR:
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "auth http server %V sent invalid server "
                      "address:\"%V\"", name, arg);
        break;

    case NGX_MAIL_AUTH_HTTP_MSG_INVALID_PORT:
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "auth http server %V sent invalid server "
                      "port:\"%V\"", name, arg);
        break;

    case NGX_MAIL_AUTH_HTTP_MSG_INVALID_HEADER:
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "auth http server %V sent invalid header in response",
                      name);
        break;

    case NGX_MAIL_AUTH_HTTP_MSG_LOGIN_FAILED:
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "client login failed: \"%V\"", arg);
        break;
    }
}


#if (NGX_DEBUG)

__unsafe static void
ngx_mail_auth_http_log_header(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *ctx, ngx_mail_auth_http_span_t *name,
    ngx_mail_auth_http_span_t *value)
{
    ngx_str_t  key, val;

    key.len = name->len;
    key.data = ctx->response->start + name->start;
    val.len = value->len;
    val.data = ctx->response->start + value->start;

    ngx_log_debug2(NGX_LOG_DEBUG_MAIL, s->connection->log, 0,
                   "mail auth http header: \"%V: %V\"", &key, &val);
}

#else

#define ngx_mail_auth_http_log_header(s, ctx, name, value)

#endif


/*
 * the conf block, of the configuration pool; file is the configuration
 * file's name, kept for a log message
 */
__unsafe static ngx_mail_auth_http_conf_t *_Nullable
ngx_mail_auth_http_conf_alloc(ngx_conf_t *cf)
{
    ngx_mail_auth_http_conf_t  *ahcf;

    ahcf = ngx_pcalloc(cf->pool, sizeof(ngx_mail_auth_http_conf_t));
    if (ahcf == NULL) {
        return NULL;
    }

    ahcf->file = cf->conf_file->file.name.data;
    ahcf->line = cf->conf_file->line;

    return ahcf;
}


/* the conf handlers' void * is the module's conf block */
__unsafe static ngx_mail_auth_http_conf_t *
ngx_mail_auth_http_conf_of(void *conf)
{
    return conf;
}


/* nginx keeps each module's conf as void * and hands it back only to this
   module's handlers, which take it back by ngx_mail_auth_http_conf_of */
__unsafe static void *
ngx_mail_auth_http_conf_to_void(ngx_mail_auth_http_conf_t *ahcf)
{
    return ahcf;
}


/* ngx_conf_t's args is an untyped array; it holds the directive's words */
__unsafe static ngx_str_t *__bidi_indexable
ngx_mail_auth_http_conf_args(ngx_conf_t *cf)
{
    return __unsafe_forge_bidi_indexable(ngx_str_t *, cf->args->elts,
                                         cf->args->nelts * sizeof(ngx_str_t));
}


/* headers is an untyped array of ngx_table_elt_t, from auth_http_header */
__unsafe static ngx_table_elt_t *__bidi_indexable
ngx_mail_auth_http_conf_headers(ngx_mail_auth_http_conf_t *conf)
{
    return __unsafe_forge_bidi_indexable(ngx_table_elt_t *,
                                         conf->headers->elts,
                                         conf->headers->nelts
                                         * sizeof(ngx_table_elt_t));
}


/* key and value are the directive's words, configuration strings */
__unsafe static ngx_int_t
ngx_mail_auth_http_conf_headers_add(ngx_mail_auth_http_conf_t *ahcf,
    ngx_str_t *key, ngx_str_t *value)
{
    ngx_table_elt_t  *__single header;

    header = ngx_array_push(ahcf->headers);
    if (header == NULL) {
        return NGX_ERROR;
    }

    header->key = *key;
    header->value = *value;

    return NGX_OK;
}


/*
 * ngx_url_t is nginx's, with no types file rule; the address, host and uri
 * it finds are blocks of the configuration pool
 */
__unsafe static ngx_int_t
ngx_mail_auth_http_parse_url(ngx_conf_t *cf, ngx_str_t *url,
    ngx_mail_auth_http_conf_t *ahcf, ngx_uint_t *unix_socket)
{
    ngx_url_t  u;

    ngx_memzero(&u, sizeof(ngx_url_t));

    u.url = *url;
    u.default_port = 80;
    u.uri_part = 1;

    if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
        if (u.err) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "%s in auth_http \"%V\"", u.err, &u.url);
        }

        return NGX_ERROR;
    }

    ahcf->peer = u.addrs;
    ahcf->host_header = u.host;
    ahcf->uri = u.uri;
    *unix_socket = (u.family == AF_UNIX);

    return NGX_OK;
}


__unsafe static void
ngx_mail_auth_http_log_no_auth_http(ngx_conf_t *cf,
    ngx_mail_auth_http_conf_t *conf)
{
    ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                  "no \"auth_http\" is defined for server in %s:%ui",
                  conf->file, conf->line);
}


/*
 * NGX_CONF_ERROR is (void *) -1, not a pointer to anything; nginx only
 * compares it
 */
__unsafe static char *_Static
ngx_mail_auth_http_conf_error(void)
{
    return __unsafe_forge_single(char *, NGX_CONF_ERROR);
}

#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif


/* the free bytes of b, last..end; last ends the data and has no bounds of its
   own, so the pointer is made from start, which has them */
static u_char *__bidi_indexable
ngx_mail_auth_http_buf_free(ngx_buf_t *b)
{
    u_char  *p;

    p = b->start;

    return p + (b->last - b->start);
}




/* n bytes of b are sent */
static void
ngx_mail_auth_http_buf_consume(ngx_buf_t *b, size_t n)
{
    b->pos = b->pos + n;
    b->last = b->last;
}

/*
 * the data of b ends off bytes after start; pos stays. Both are made from
 * start, whose bounds are the whole buffer: a pos made from pos itself has
 * the old pos..last as bounds, and a longer last traps
 */
static void
ngx_mail_auth_http_buf_set_last(ngx_buf_t *b, size_t off)
{
    u_char  *start;

    start = b->start;

    b->pos = start + (b->pos - b->start);
    b->last = start + off;
}


/* n bytes of src at p; returns the end of the copy */
static u_char *__bidi_indexable
ngx_mail_auth_http_put(u_char *__bidi_indexable p,
    const void *__sized_by(n) src, size_t n)
{
    ngx_memcpy(p, src, n);

    return p + n;
}


#define ngx_mail_auth_http_put_str(p, s)                                     \
    ngx_mail_auth_http_put(p, (s)->data, (s)->len)

#define ngx_mail_auth_http_put_lit(p, lit)                                   \
    ngx_mail_auth_http_put(p, lit, sizeof(lit) - 1)


/* name equals the n bytes of lit, ignoring ASCII case as ngx_strncasecmp does */
static ngx_uint_t
ngx_mail_auth_http_name_is(u_char *__counted_by(len) name, size_t len,
    const char *__counted_by(n) lit, size_t n)
{
    size_t  i;
    u_char  c1, c2;

    if (len != n) {
        return 0;
    }

    for (i = 0; i < n; i++) {
        c1 = name[i];
        c2 = (u_char) lit[i];

        c1 = (c1 >= 'A' && c1 <= 'Z') ? (c1 | 0x20) : c1;
        c2 = (c2 >= 'A' && c2 <= 'Z') ? (c2 | 0x20) : c2;

        if (c1 != c2) {
            return 0;
        }
    }

    return 1;
}


#define ngx_mail_auth_http_is(name, len, lit)                                \
    ngx_mail_auth_http_name_is(name, len, lit, sizeof(lit) - 1)


/* the method names nginx sends in Auth-Method, by s->auth_method */
static u_char *__bidi_indexable
ngx_mail_auth_http_put_method(u_char *__bidi_indexable p, ngx_uint_t method)
{
    switch (method) {
    case NGX_MAIL_AUTH_APOP:
        return ngx_mail_auth_http_put_lit(p, "apop");
    case NGX_MAIL_AUTH_CRAM_MD5:
        return ngx_mail_auth_http_put_lit(p, "cram-md5");
    case NGX_MAIL_AUTH_EXTERNAL:
        return ngx_mail_auth_http_put_lit(p, "external");
    case NGX_MAIL_AUTH_NONE:
        return ngx_mail_auth_http_put_lit(p, "none");
    default: /* NGX_MAIL_AUTH_PLAIN, NGX_MAIL_AUTH_LOGIN, _LOGIN_USERNAME */
        return ngx_mail_auth_http_put_lit(p, "plain");
    }
}


/* the longest name above */
#define NGX_MAIL_AUTH_HTTP_METHOD_LEN  (sizeof("cram-md5") - 1)


/*
 * the bytes of span: a pointer into the response buffer with the buffer's
 * bounds, a borrow of ctx, so the checker refuses it once ctx is freed
 */
static u_char *__bidi_indexable
ngx_mail_auth_http_span_data(ngx_mail_auth_http_ctx_t *ctx,
    ngx_mail_auth_http_span_t *span)
{
    u_char  *start;

    start = ctx->response->start;

    return start + span->start;
}


/* a copy of the n bytes at src in pool */
static ngx_int_t
ngx_mail_auth_http_copy(ngx_pool_t *pool, ngx_str_t *dst,
    u_char *__counted_by(n) src, size_t n)
{
    u_char  *p;

    p = ngx_pnalloc(pool, n);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, src, n);

    ngx_mail_auth_http_str_set(dst, p, n);

    return NGX_OK;
}


/*
 * a copy of the n bytes of lit in pool; nginx pointed the conf string at the
 * literal, which a checked ngx_str_t (data not const) cannot hold
 */
static ngx_int_t
ngx_mail_auth_http_conf_lit(ngx_pool_t *pool, ngx_str_t *dst,
    const char *__counted_by(n) lit, size_t n)
{
    u_char  *p;

    p = ngx_pnalloc(pool, n);
    if (p == NULL) {
        return NGX_ERROR;
    }

    (void) ngx_mail_auth_http_put(p, lit, n);

    ngx_mail_auth_http_str_set(dst, p, n);

    return NGX_OK;
}


#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif
/* the number of auth_http_header directives; headers is configuration memory */
static ngx_uint_t
ngx_mail_auth_http_conf_nheaders(ngx_mail_auth_http_conf_t *conf)
{
    ngx_uint_t  n;

    n = 0;

    __unsafe {
        if (conf->headers) {
            n = conf->headers->nelts;
        }
    }

    return n;
}
#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif


/* the request, response buffer and peer of a new ctx, blocks of its pool */
static ngx_int_t
ngx_mail_auth_http_ctx_fill(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *ctx, const ngx_mail_auth_http_conf_t *ahcf)
{
    ngx_buf_t              *request, *response;
    ngx_peer_connection_t  *peer;

    request = ngx_mail_auth_http_create_request(s, ctx->pool, ahcf);
    if (request == NULL) {
        return NGX_ERROR;
    }

    ctx->request = request;

    /*
     * nginx made the response buffer at the first read; it is made here so
     * the handlers never see it null
     */
    response = ngx_create_temp_buf(ctx->pool, 1024);
    if (response == NULL) {
        return NGX_ERROR;
    }

    ctx->response = response;

    peer = ngx_mail_auth_http_peer_create(ctx, ahcf, s);
    if (peer == NULL) {
        return NGX_ERROR;
    }

    ctx->peer = peer;

    return NGX_OK;
}


void
ngx_mail_auth_http_init(ngx_mail_session_t *s)
{
    ngx_int_t                   rc;
    ngx_event_t                *wev;
    ngx_mail_auth_http_ctx_t   *_Owned ctx;
    ngx_mail_auth_http_conf_t  *ahcf;

    ngx_mail_auth_http_log_action(s, "in http auth state");

    ctx = ngx_mail_auth_http_ctx_create(s);
    if (ctx == NULL) {
        ngx_mail_auth_http_internal_error(s);
        return;
    }

    ahcf = ngx_mail_auth_http_conf(s);

    if (ngx_mail_auth_http_ctx_fill(s, ctx, ahcf) != NGX_OK) {
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
        return;
    }

    rc = ngx_event_connect_peer(ctx->peer);

    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
        return;
    }

    /*
     * the reply the auth state queued is not sent: if a client reset made
     * ngx_mail_send fail, it would free the session pc still points at
     */
    ngx_mail_auth_http_str_set(&s->out, s->out.data, 0);

    ctx->in_headers = 0;

    wev = ngx_mail_auth_http_peer_connected(s, ctx, ahcf->timeout);

    ngx_mail_auth_http_ctx_put(s, ctx);

    if (rc == NGX_OK) {
        ngx_mail_auth_http_write_handler(wev);
        return;
    }
}


static void
ngx_mail_auth_http_write_handler(ngx_event_t *wev)
{
    ssize_t                     n, size;
    ngx_buf_t                  *b;
    ngx_connection_t           *c;
    ngx_mail_session_t         *s;
    ngx_mail_auth_http_ctx_t   *_Owned ctx;
    ngx_mail_auth_http_conf_t  *ahcf;

    c = ngx_mail_auth_http_event_connection(wev);
    s = ngx_mail_auth_http_session(c);

    ctx = ngx_mail_auth_http_ctx_take(s);

    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, wev->log, 0,
                   "mail auth http write handler");

    if (wev->timedout) {
        ngx_mail_auth_http_log(s, ctx, NGX_MAIL_AUTH_HTTP_MSG_TIMED_OUT, NULL);
        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
        return;
    }

    b = ctx->request;

    size = b->last - b->pos;

    n = ngx_mail_auth_http_send_bytes(c, b->pos, size);

    if (n == NGX_ERROR) {
        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
        return;
    }

    if (n > 0) {
        ngx_mail_auth_http_buf_consume(b, n);

        if (n == size) {
            if (ngx_mail_auth_http_write_done(wev) != NGX_OK) {
                ngx_mail_auth_http_peer_close(ctx);
                ngx_mail_auth_http_ctx_free(ctx);
                ngx_mail_auth_http_internal_error(s);
                return;
            }

            ngx_mail_auth_http_ctx_put(s, ctx);
            return;
        }
    }

    if (!wev->timer_set) {
        ahcf = ngx_mail_auth_http_conf(s);
        ngx_mail_auth_http_add_timer(wev, ahcf->timeout);
    }

    ngx_mail_auth_http_ctx_put(s, ctx);
}


static void
ngx_mail_auth_http_read_handler(ngx_event_t *rev)
{
    u_char                    *p;
    ssize_t                    n, size;
    ngx_buf_t                 *b;
    ngx_connection_t          *c;
    ngx_mail_session_t        *s;
    ngx_mail_auth_http_ctx_t  *_Owned ctx;

    c = ngx_mail_auth_http_event_connection(rev);
    s = ngx_mail_auth_http_session(c);

    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, rev->log, 0,
                   "mail auth http read handler");

    ctx = ngx_mail_auth_http_ctx_take(s);

    if (rev->timedout) {
        ngx_mail_auth_http_log(s, ctx, NGX_MAIL_AUTH_HTTP_MSG_TIMED_OUT, NULL);
        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
        return;
    }

    b = ctx->response;

    size = b->end - b->last;

    /*
     * nginx reads at pos with the room after last; every handler leaves pos
     * at last when it waits for more, so reading at last is the same bytes
     */
    p = ngx_mail_auth_http_buf_free(b);

    n = ngx_mail_auth_http_recv_bytes(c, p, size);

    if (n > 0) {
        ngx_mail_auth_http_buf_set_last(b, (b->last - b->start) + n);

        if (ctx->in_headers) {
            ngx_mail_auth_http_process_headers(s, ctx);

        } else {
            ngx_mail_auth_http_ignore_status_line(s, ctx);
        }

        return;
    }

    if (n == NGX_AGAIN) {
        ngx_mail_auth_http_ctx_put(s, ctx);
        return;
    }

    ngx_mail_auth_http_peer_close(ctx);
    ngx_mail_auth_http_ctx_free(ctx);
    ngx_mail_auth_http_internal_error(s);
}


static void
ngx_mail_auth_http_ignore_status_line(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *_Owned ctx)
{
    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, s->connection->log, 0,
                   "mail auth http process status line");

    switch (ngx_mail_auth_http_parse_status_line(ctx)) {

    case NGX_AGAIN:
        ngx_mail_auth_http_ctx_put(s, ctx);
        return;

    case NGX_ERROR:
        ngx_mail_auth_http_log(s, ctx, NGX_MAIL_AUTH_HTTP_MSG_INVALID_RESPONSE,
                               NULL);
        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
        return;

    default: /* NGX_OK */
        ctx->state = 0;
        ctx->in_headers = 1;
        ngx_mail_auth_http_process_headers(s, ctx);
        return;
    }
}


/*
 * skips the status line: NGX_OK with pos after it, or at the start when the
 * response has none; NGX_AGAIN for more; NGX_ERROR for a bad line end
 */
static ngx_int_t
ngx_mail_auth_http_parse_status_line(ngx_mail_auth_http_ctx_t *ctx)
{
    u_char     *p, ch;
    ngx_buf_t  *b;
    enum  {
        sw_start = 0,
        sw_H,
        sw_HT,
        sw_HTT,
        sw_HTTP,
        sw_skip,
        sw_almost_done
    } state;

    state = ctx->state;
    b = ctx->response;

    for (p = b->pos; p < b->last; p++) {
        ch = *p;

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

            return NGX_ERROR;
        }
    }

    b->pos = p;
    b->last = b->last;
    ctx->state = state;

    return NGX_AGAIN;

next:

    /* no status line: the response is read again from its start as headers */
    b->pos = b->start;
    b->last = b->last;

    return NGX_OK;

done:

    b->pos = p + 1;
    b->last = b->last;

    return NGX_OK;
}


static void
ngx_mail_auth_http_process_headers(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *_Owned ctx)
{
    u_char      *p, *start, *name, *value, *code;
    time_t       timer;
    size_t       len, size, alen;
    ngx_int_t    rc, port, n;
    ngx_pool_t  *pool;
    ngx_addr_t  *peer;

    ngx_mail_auth_http_span_t  nspan, vspan;

    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, s->connection->log, 0,
                   "mail auth http process headers");

    pool = ngx_mail_auth_http_client_pool(s);

    for ( ;; ) {
        rc = ngx_mail_auth_http_parse_header_line(s, ctx);

        if (rc == NGX_OK) {

            nspan.start = ctx->header_name_start;
            nspan.len = ctx->header_name_end - ctx->header_name_start;
            vspan.start = ctx->header_start;
            vspan.len = ctx->header_end - ctx->header_start;

            /* views of the response buffer, borrows of ctx */
            name = ngx_mail_auth_http_span_data(ctx, &nspan);
            value = ngx_mail_auth_http_span_data(ctx, &vspan);
            len = vspan.len;

            ngx_mail_auth_http_log_header(s, ctx, &nspan, &vspan);

            if (ngx_mail_auth_http_is(name, nspan.len, "Auth-Status")) {

                if (len == 2 && value[0] == 'O' && value[1] == 'K') {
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

                ctx->errmsg = vspan;

                /*
                 * nginx's SMTP reply was the value itself, so an empty one
                 * counted as no failure; POP3 and IMAP add a prefix
                 */
                ctx->failed = (s->protocol != NGX_MAIL_SMTP_PROTOCOL
                               || len != 0);

                continue;
            }

            if (ngx_mail_auth_http_is(name, nspan.len, "Auth-Server")) {
                ctx->addr = vspan;
                continue;
            }

            if (ngx_mail_auth_http_is(name, nspan.len, "Auth-Port")) {
                ctx->port = vspan;
                continue;
            }

            if (ngx_mail_auth_http_is(name, nspan.len, "Auth-User")) {
                if (ngx_mail_auth_http_copy(pool, &s->login, value, len)
                    != NGX_OK)
                {
                    ngx_mail_auth_http_peer_close(ctx);
                    ngx_mail_auth_http_ctx_free(ctx);
                    ngx_mail_auth_http_internal_error(s);
                    return;
                }

                continue;
            }

            if (ngx_mail_auth_http_is(name, nspan.len, "Auth-Pass")) {
                if (ngx_mail_auth_http_copy(pool, &s->passwd, value, len)
                    != NGX_OK)
                {
                    ngx_mail_auth_http_peer_close(ctx);
                    ngx_mail_auth_http_ctx_free(ctx);
                    ngx_mail_auth_http_internal_error(s);
                    return;
                }

                continue;
            }

            if (ngx_mail_auth_http_is(name, nspan.len, "Auth-Wait")) {
                n = ngx_atoi(value, len);

                if (n != NGX_ERROR) {
                    ctx->sleep = n;
                }

                continue;
            }

            if (ngx_mail_auth_http_is(name, nspan.len, "Auth-Error-Code")) {
                /* nginx copied it here, and again into the SMTP reply */
                ctx->errcode = vspan;
                continue;
            }

            /* ignore other headers */

            continue;
        }

        if (rc == NGX_DONE) {
            ngx_log_debug0(NGX_LOG_DEBUG_MAIL, s->connection->log, 0,
                           "mail auth http header done");

            ngx_mail_auth_http_peer_close(ctx);

            ngx_mail_auth_http_client_write_send(s);

            if (ctx->failed) {

                ngx_mail_auth_http_log(s, ctx,
                                       NGX_MAIL_AUTH_HTTP_MSG_LOGIN_FAILED,
                                       &ctx->errmsg);

                value = ngx_mail_auth_http_span_data(ctx, &ctx->errmsg);
                code = ngx_mail_auth_http_span_data(ctx, &ctx->errcode);

                switch (s->protocol) {

                case NGX_MAIL_POP3_PROTOCOL:
                    size = sizeof("-ERR ") - 1 + ctx->errmsg.len
                           + sizeof(CRLF) - 1;
                    break;

                case NGX_MAIL_IMAP_PROTOCOL:
                    size = s->tag.len + sizeof("NO ") - 1 + ctx->errmsg.len
                           + sizeof(CRLF) - 1;
                    break;

                default: /* NGX_MAIL_SMTP_PROTOCOL */

                    /* no Auth-Error-Code: "535 5.7.0" */
                    len = ctx->errcode.len ? ctx->errcode.len
                                           : sizeof("535 5.7.0") - 1;

                    size = len + ctx->errmsg.len + sizeof(" " CRLF) - 1;
                    break;
                }

                start = ngx_pnalloc(pool, size);
                if (start == NULL) {
                    ngx_mail_auth_http_ctx_free(ctx);
                    ngx_mail_auth_http_internal_error(s);
                    return;
                }

                p = start;

                switch (s->protocol) {

                case NGX_MAIL_POP3_PROTOCOL:
                    p = ngx_mail_auth_http_put_lit(p, "-ERR ");
                    break;

                case NGX_MAIL_IMAP_PROTOCOL:
                    p = ngx_mail_auth_http_put_str(p, &s->tag);
                    p = ngx_mail_auth_http_put_lit(p, "NO ");
                    break;

                default: /* NGX_MAIL_SMTP_PROTOCOL */
                    if (ctx->errcode.len) {
                        p = ngx_mail_auth_http_put(p, code, ctx->errcode.len);

                    } else {
                        p = ngx_mail_auth_http_put_lit(p, "535 5.7.0");
                    }

                    *p++ = ' ';
                    break;
                }

                p = ngx_mail_auth_http_put(p, value, ctx->errmsg.len);
                *p++ = CR; *p++ = LF;

                ngx_mail_auth_http_str_set(&s->out, start, size);

                timer = ctx->sleep;

                ngx_mail_auth_http_ctx_free(ctx);

                if (timer == 0) {
                    s->quit = 1;
                    ngx_mail_auth_http_client_send(s);
                    return;
                }

                ngx_mail_auth_http_client_sleep(s, timer);

                return;
            }

            if (s->auth_wait) {
                timer = ctx->sleep;

                ngx_mail_auth_http_ctx_free(ctx);

                if (timer == 0) {
                    ngx_mail_auth_http_init(s);
                    return;
                }

                ngx_mail_auth_http_client_sleep(s, timer);

                return;
            }

            if (ctx->addr.len == 0 || ctx->port.len == 0) {
                ngx_mail_auth_http_log(s, ctx,
                                       NGX_MAIL_AUTH_HTTP_MSG_NO_SERVER, NULL);
                ngx_mail_auth_http_ctx_free(ctx);
                ngx_mail_auth_http_internal_error(s);
                return;
            }

            if (s->passwd.data == NULL
                && s->protocol != NGX_MAIL_SMTP_PROTOCOL)
            {
                ngx_mail_auth_http_log(s, ctx,
                                       NGX_MAIL_AUTH_HTTP_MSG_NO_PASSWORD,
                                       NULL);
                ngx_mail_auth_http_ctx_free(ctx);
                ngx_mail_auth_http_internal_error(s);
                return;
            }

            peer = ngx_mail_auth_http_addr_alloc(pool);
            if (peer == NULL) {
                ngx_mail_auth_http_ctx_free(ctx);
                ngx_mail_auth_http_internal_error(s);
                return;
            }

            alen = ctx->addr.len;
            value = ngx_mail_auth_http_span_data(ctx, &ctx->addr);

            rc = ngx_parse_addr(pool, peer, value, alen);

            switch (rc) {
            case NGX_OK:
                break;

            case NGX_DECLINED:
                ngx_mail_auth_http_log(s, ctx,
                                       NGX_MAIL_AUTH_HTTP_MSG_INVALID_ADDR,
                                       &ctx->addr);
                /* fall through */

            default:
                ngx_mail_auth_http_ctx_free(ctx);
                ngx_mail_auth_http_internal_error(s);
                return;
            }

            code = ngx_mail_auth_http_span_data(ctx, &ctx->port);

            port = ngx_atoi(code, ctx->port.len);
            if (port == NGX_ERROR || port < 1 || port > 65535) {
                ngx_mail_auth_http_log(s, ctx,
                                       NGX_MAIL_AUTH_HTTP_MSG_INVALID_PORT,
                                       &ctx->port);
                ngx_mail_auth_http_ctx_free(ctx);
                ngx_mail_auth_http_internal_error(s);
                return;
            }

            len = alen + 1 + ctx->port.len;

            start = ngx_pnalloc(pool, len);
            if (start == NULL) {
                ngx_mail_auth_http_ctx_free(ctx);
                ngx_mail_auth_http_internal_error(s);
                return;
            }

            p = ngx_mail_auth_http_put(start, value, alen);
            *p++ = ':';
            (void) ngx_mail_auth_http_put(p, code, ctx->port.len);

            ngx_mail_auth_http_addr_finish(peer, (in_port_t) port, start, len);

            ngx_mail_auth_http_ctx_free(ctx);
            ngx_mail_auth_http_proxy_init(s, peer);

            return;
        }

        if (rc == NGX_AGAIN ) {
            ngx_mail_auth_http_ctx_put(s, ctx);
            return;
        }

        /* rc == NGX_ERROR */

        ngx_mail_auth_http_log(s, ctx, NGX_MAIL_AUTH_HTTP_MSG_INVALID_HEADER,
                               NULL);
        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);

        return;
    }
}


static void
ngx_mail_auth_sleep_handler(ngx_event_t *rev)
{
    ngx_msec_t           timeout;
    ngx_connection_t    *c;
    ngx_mail_session_t  *s;

    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, rev->log, 0, "mail auth sleep handler");

    c = ngx_mail_auth_http_event_connection(rev);
    s = ngx_mail_auth_http_session(c);

    if (rev->timedout) {

        rev->timedout = 0;

        if (s->auth_wait) {
            s->auth_wait = 0;
            ngx_mail_auth_http_init(s);
            return;
        }

        timeout = ngx_mail_auth_http_back_to_auth(rev, s);

        s->mail_state = 0;
        s->auth_method = NGX_MAIL_AUTH_PLAIN;

        ngx_mail_auth_http_log_action(s, "in auth state");

        ngx_mail_auth_http_client_send(s);

        /* c is one of nginx's connection slots, read after a close too */
        if (c->destroyed) {
            return;
        }

        ngx_mail_auth_http_add_timer(rev, timeout);

        if (rev->ready) {
            ngx_mail_auth_http_call_handler(rev);
            return;
        }

        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_mail_auth_http_close_client(c);
        }

        return;
    }

    if (rev->active) {
        if (ngx_handle_read_event(rev, 0) != NGX_OK) {
            ngx_mail_auth_http_close_client(c);
        }
    }
}


static ngx_int_t
ngx_mail_auth_http_parse_header_line(ngx_mail_session_t *s,
    ngx_mail_auth_http_ctx_t *ctx)
{
    u_char      c, ch, *p;
    size_t      off;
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

    state = ctx->state;
    b = ctx->response;

    for (p = b->pos; p < b->last; p++) {
        ch = *p;
        off = p - b->start;

        switch (state) {

        /* first char */
        case sw_start:

            switch (ch) {
            case CR:
                ctx->header_end = off;
                state = sw_header_almost_done;
                break;
            case LF:
                ctx->header_end = off;
                goto header_done;
            default:
                state = sw_name;
                ctx->header_name_start = off;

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
                ctx->header_name_end = off;
                state = sw_space_before_value;
                break;
            }

            if (ch == '-') {
                break;
            }

            if (ch >= '0' && ch <= '9') {
                break;
            }

            return NGX_ERROR;

        /* space* before header value */
        case sw_space_before_value:
            switch (ch) {
            case ' ':
                break;
            case CR:
                ctx->header_start = off;
                ctx->header_end = off;
                state = sw_almost_done;
                break;
            case LF:
                ctx->header_start = off;
                ctx->header_end = off;
                goto done;
            default:
                ctx->header_start = off;
                state = sw_value;
                break;
            }
            break;

        /* header value */
        case sw_value:
            switch (ch) {
            case ' ':
                ctx->header_end = off;
                state = sw_space_after_value;
                break;
            case CR:
                ctx->header_end = off;
                state = sw_almost_done;
                break;
            case LF:
                ctx->header_end = off;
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

    b->pos = p;
    b->last = b->last;
    ctx->state = state;

    return NGX_AGAIN;

done:

    b->pos = p + 1;
    b->last = b->last;
    ctx->state = sw_start;

    return NGX_OK;

header_done:

    b->pos = p + 1;
    b->last = b->last;
    ctx->state = sw_start;

    return NGX_DONE;
}


static void
ngx_mail_auth_http_block_read(ngx_event_t *rev)
{
    ngx_connection_t          *c;
    ngx_mail_session_t        *s;
    ngx_mail_auth_http_ctx_t  *_Owned ctx;

    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, rev->log, 0,
                   "mail auth http block read");

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        c = ngx_mail_auth_http_event_connection(rev);
        s = ngx_mail_auth_http_session(c);

        ctx = ngx_mail_auth_http_ctx_take(s);

        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
    }
}


static void
ngx_mail_auth_http_block_write(ngx_event_t *wev)
{
    ngx_connection_t          *c;
    ngx_mail_session_t        *s;
    ngx_mail_auth_http_ctx_t  *_Owned ctx;

    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, wev->log, 0,
                   "mail auth http block write");

    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        c = ngx_mail_auth_http_event_connection(wev);
        s = ngx_mail_auth_http_session(c);

        ctx = ngx_mail_auth_http_ctx_take(s);

        ngx_mail_auth_http_peer_close(ctx);
        ngx_mail_auth_http_ctx_free(ctx);
        ngx_mail_auth_http_internal_error(s);
    }
}


static void
ngx_mail_auth_http_dummy_handler(ngx_event_t *ev)
{
    ngx_log_debug0(NGX_LOG_DEBUG_MAIL, ev->log, 0,
                   "mail auth http dummy handler");
}


static ngx_buf_t *_Nullable _In_pool_of(pool)
ngx_mail_auth_http_create_request(ngx_mail_session_t *s, ngx_pool_t *pool,
    const ngx_mail_auth_http_conf_t *ahcf)
{
    u_char                    *p, *start;
    size_t                     len;
    ngx_buf_t                 *b;
    ngx_str_t                  login, passwd;
    ngx_str_t                 *pw;
    ngx_mail_auth_http_client_t  ci;
#if (NGX_MAIL_SSL)
    ngx_connection_t          *c;
    ngx_str_t                  protocol, cipher, verify, subject, issuer,
                               serial, fingerprint, raw_cert, cert;
    ngx_mail_ssl_conf_t       *sslcf;
#endif

    if (ngx_mail_auth_http_escape(pool, &s->login, &login) != NGX_OK) {
        return NULL;
    }

    if (ngx_mail_auth_http_escape(pool, &s->passwd, &passwd) != NGX_OK) {
        return NULL;
    }

    ngx_mail_auth_http_client_info(s, &ci);

#if (NGX_MAIL_SSL)

    c = s->connection;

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

    len = sizeof("GET ") - 1 + ahcf->uri.len + sizeof(" HTTP/1.0" CRLF) - 1
          + sizeof("Host: ") - 1 + ahcf->host_header.len + sizeof(CRLF) - 1
          + sizeof("Auth-Method: ") - 1
                + NGX_MAIL_AUTH_HTTP_METHOD_LEN
                + sizeof(CRLF) - 1
          + sizeof("Auth-User: ") - 1 + login.len + sizeof(CRLF) - 1
          + sizeof("Auth-Pass: ") - 1 + passwd.len + sizeof(CRLF) - 1
          + sizeof("Auth-Salt: ") - 1 + s->salt.len
          + sizeof("Auth-Protocol: ") - 1 + ci.protocol.len
                + sizeof(CRLF) - 1
          + sizeof("Auth-Login-Attempt: ") - 1 + NGX_INT_T_LEN
                + sizeof(CRLF) - 1
          + sizeof("Client-IP: ") - 1 + ci.addr_text.len
                + sizeof(CRLF) - 1
          + sizeof("Client-Host: ") - 1 + s->host.len + sizeof(CRLF) - 1
          + ahcf->header.len
          + sizeof(CRLF) - 1;

    if (ci.proxy_protocol) {
        len += sizeof("Proxy-Protocol-Addr: ") - 1
                     + ci.src_addr.len + sizeof(CRLF) - 1
               + sizeof("Proxy-Protocol-Port: ") - 1
                     + sizeof("65535") - 1 + sizeof(CRLF) - 1
               + sizeof("Proxy-Protocol-Server-Addr: ") - 1
                     + ci.dst_addr.len + sizeof(CRLF) - 1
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

    /* the request is written at p, which has the bounds of the buffer */
    start = ngx_mail_auth_http_buf_free(b);
    p = start;

    p = ngx_mail_auth_http_put_lit(p, "GET ");
    p = ngx_mail_auth_http_put_str(p, &ahcf->uri);
    p = ngx_mail_auth_http_put_lit(p, " HTTP/1.0" CRLF);

    p = ngx_mail_auth_http_put_lit(p, "Host: ");
    p = ngx_mail_auth_http_put_str(p, &ahcf->host_header);
    *p++ = CR; *p++ = LF;

    p = ngx_mail_auth_http_put_lit(p, "Auth-Method: ");
    p = ngx_mail_auth_http_put_method(p, s->auth_method);
    *p++ = CR; *p++ = LF;

    p = ngx_mail_auth_http_put_lit(p, "Auth-User: ");
    p = ngx_mail_auth_http_put_str(p, &login);
    *p++ = CR; *p++ = LF;

    p = ngx_mail_auth_http_put_lit(p, "Auth-Pass: ");
    p = ngx_mail_auth_http_put_str(p, &passwd);
    *p++ = CR; *p++ = LF;

    if ((s->auth_method == NGX_MAIL_AUTH_APOP
         || s->auth_method == NGX_MAIL_AUTH_CRAM_MD5)
        && s->salt.len)
    {
        /* the salt ends with CRLF */
        p = ngx_mail_auth_http_put_lit(p, "Auth-Salt: ");
        p = ngx_mail_auth_http_put_str(p, &s->salt);

        pw = &s->passwd;
        pw->len = 0;
        pw->data = NULL;
    }

    p = ngx_mail_auth_http_put_lit(p, "Auth-Protocol: ");
    p = ngx_mail_auth_http_put_str(p, &ci.protocol);
    *p++ = CR; *p++ = LF;

    p = ngx_mail_auth_http_put_lit(p, "Auth-Login-Attempt: ");
    p += ngx_mail_auth_http_put_uint(p, NGX_INT_T_LEN, s->login_attempt);
    *p++ = CR; *p++ = LF;

    p = ngx_mail_auth_http_put_lit(p, "Client-IP: ");
    p = ngx_mail_auth_http_put_str(p, &ci.addr_text);
    *p++ = CR; *p++ = LF;

    if (s->host.len) {
        p = ngx_mail_auth_http_put_lit(p, "Client-Host: ");
        p = ngx_mail_auth_http_put_str(p, &s->host);
        *p++ = CR; *p++ = LF;
    }

    if (ci.proxy_protocol) {
        p = ngx_mail_auth_http_put_lit(p, "Proxy-Protocol-Addr: ");
        p = ngx_mail_auth_http_put_str(p, &ci.src_addr);
        *p++ = CR; *p++ = LF;

        p = ngx_mail_auth_http_put_lit(p, "Proxy-Protocol-Port: ");
        p += ngx_mail_auth_http_put_uint(p, sizeof("65535") - 1,
                                         ci.src_port);
        *p++ = CR; *p++ = LF;

        p = ngx_mail_auth_http_put_lit(p, "Proxy-Protocol-Server-Addr: ");
        p = ngx_mail_auth_http_put_str(p, &ci.dst_addr);
        *p++ = CR; *p++ = LF;

        p = ngx_mail_auth_http_put_lit(p, "Proxy-Protocol-Server-Port: ");
        p += ngx_mail_auth_http_put_uint(p, sizeof("65535") - 1,
                                         ci.dst_port);
        *p++ = CR; *p++ = LF;
    }

    if (s->auth_method == NGX_MAIL_AUTH_NONE) {

        /* HELO, MAIL FROM, and RCPT TO can't contain CRLF, no need to escape */

        p = ngx_mail_auth_http_put_lit(p, "Auth-SMTP-Helo: ");
        p = ngx_mail_auth_http_put_str(p, &s->smtp_helo);
        *p++ = CR; *p++ = LF;

        p = ngx_mail_auth_http_put_lit(p, "Auth-SMTP-From: ");
        p = ngx_mail_auth_http_put_str(p, &s->smtp_from);
        *p++ = CR; *p++ = LF;

        p = ngx_mail_auth_http_put_lit(p, "Auth-SMTP-To: ");
        p = ngx_mail_auth_http_put_str(p, &s->smtp_to);
        *p++ = CR; *p++ = LF;

    }

#if (NGX_MAIL_SSL)

    if (c->ssl) {
        p = ngx_mail_auth_http_put_lit(p, "Auth-SSL: on" CRLF);

        if (protocol.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Protocol: ");
            p = ngx_mail_auth_http_put_str(p, &protocol);
            *p++ = CR; *p++ = LF;
        }

        if (cipher.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Cipher: ");
            p = ngx_mail_auth_http_put_str(p, &cipher);
            *p++ = CR; *p++ = LF;
        }

        if (verify.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Verify: ");
            p = ngx_mail_auth_http_put_str(p, &verify);
            *p++ = CR; *p++ = LF;
        }

        if (subject.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Subject: ");
            p = ngx_mail_auth_http_put_str(p, &subject);
            *p++ = CR; *p++ = LF;
        }

        if (issuer.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Issuer: ");
            p = ngx_mail_auth_http_put_str(p, &issuer);
            *p++ = CR; *p++ = LF;
        }

        if (serial.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Serial: ");
            p = ngx_mail_auth_http_put_str(p, &serial);
            *p++ = CR; *p++ = LF;
        }

        if (fingerprint.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Fingerprint: ");
            p = ngx_mail_auth_http_put_str(p, &fingerprint);
            *p++ = CR; *p++ = LF;
        }

        if (cert.len) {
            p = ngx_mail_auth_http_put_lit(p, "Auth-SSL-Cert: ");
            p = ngx_mail_auth_http_put_str(p, &cert);
            *p++ = CR; *p++ = LF;
        }
    }

#endif

    if (ahcf->header.len) {
        p = ngx_mail_auth_http_put_str(p, &ahcf->header);
    }

    /* add "\r\n" at the header end */
    *p++ = CR; *p++ = LF;

    ngx_mail_auth_http_buf_set_last(b, p - start);

#if (NGX_DEBUG_MAIL_PASSWD)
    ngx_log_debug2(NGX_LOG_DEBUG_MAIL, s->connection->log, 0,
                   "mail auth http header:%N\"%*s\"",
                   (size_t) (b->last - b->pos), b->pos);
#endif

    return b;
}


static ngx_int_t
ngx_mail_auth_http_escape(ngx_pool_t *pool, ngx_str_t *text, ngx_str_t *escaped)
{
    u_char     *p;
    size_t      len;
    uintptr_t   n;

    n = ngx_mail_auth_http_escape_count(text);

    if (n == 0) {
        *escaped = *text;
        return NGX_OK;
    }

    len = text->len + n * 2;

    p = ngx_pnalloc(pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_mail_auth_http_escape_to(p, len, text);

    ngx_mail_auth_http_str_set(escaped, p, len);

    return NGX_OK;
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

    return ngx_mail_auth_http_conf_to_void(ahcf);
}


static char *_Nullable
ngx_mail_auth_http_merge_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_mail_auth_http_conf_t  *prev = ngx_mail_auth_http_conf_of(parent);
    ngx_mail_auth_http_conf_t  *conf = ngx_mail_auth_http_conf_of(child);

    u_char           *p, *start;
    size_t            len;
    ngx_uint_t        i, n;
    ngx_table_elt_t  *header;

    if (conf->peer == NULL) {
        conf->peer = prev->peer;
        conf->host_header = prev->host_header;
        conf->uri = prev->uri;

        if (conf->peer == NULL) {
            ngx_mail_auth_http_log_no_auth_http(cf, conf);
            return ngx_mail_auth_http_conf_error();
        }
    }

    ngx_conf_merge_msec_value(conf->timeout, prev->timeout, 60000);

    ngx_conf_merge_value(conf->pass_client_cert, prev->pass_client_cert, 0);

    if (conf->headers == NULL) {
        conf->headers = prev->headers;
        conf->header = prev->header;
    }

    n = ngx_mail_auth_http_conf_nheaders(conf);

    if (conf->headers && conf->header.len == 0) {
        len = 0;
        header = ngx_mail_auth_http_conf_headers(conf);
        for (i = 0; i < n; i++) {
            len += header[i].key.len + 2 + header[i].value.len + 2;
        }

        start = ngx_pnalloc(cf->pool, len);
        if (start == NULL) {
            return ngx_mail_auth_http_conf_error();
        }

        p = start;

        for (i = 0; i < n; i++) {
            p = ngx_mail_auth_http_put_str(p, &header[i].key);
            *p++ = ':'; *p++ = ' ';
            p = ngx_mail_auth_http_put_str(p, &header[i].value);
            *p++ = CR; *p++ = LF;
        }

        ngx_mail_auth_http_str_set(&conf->header, start, len);
    }

    return NGX_CONF_OK;
}


static char *_Nullable
ngx_mail_auth_http(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_mail_auth_http_conf_t *ahcf = ngx_mail_auth_http_conf_of(conf);

    ngx_str_t   *value, url;
    ngx_uint_t   unix_socket;

    value = ngx_mail_auth_http_conf_args(cf);

    url = value[1];

    /* ngx_strncmp stopped at a NUL, so a shorter name never matched */
    if (url.len >= 7 && ngx_memcmp(url.data, "http://", 7) == 0) {
        ngx_mail_auth_http_str_set(&url, url.data + 7, url.len - 7);
    }

    if (ngx_mail_auth_http_parse_url(cf, &url, ahcf, &unix_socket) != NGX_OK) {
        return ngx_mail_auth_http_conf_error();
    }

    if (unix_socket) {
        if (ngx_mail_auth_http_conf_lit(cf->pool, &ahcf->host_header,
                                        "localhost", sizeof("localhost") - 1)
            != NGX_OK)
        {
            return ngx_mail_auth_http_conf_error();
        }
    }

    if (ahcf->uri.len == 0) {
        if (ngx_mail_auth_http_conf_lit(cf->pool, &ahcf->uri, "/", 1)
            != NGX_OK)
        {
            return ngx_mail_auth_http_conf_error();
        }
    }

    return NGX_CONF_OK;
}


static char *_Nullable
ngx_mail_auth_http_header(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_mail_auth_http_conf_t *ahcf = ngx_mail_auth_http_conf_of(conf);

    ngx_str_t  *value;

    if (ahcf->headers == NULL) {
        ahcf->headers = ngx_array_create(cf->pool, 1, sizeof(ngx_table_elt_t));
        if (ahcf->headers == NULL) {
            return ngx_mail_auth_http_conf_error();
        }
    }

    value = ngx_mail_auth_http_conf_args(cf);

    if (ngx_mail_auth_http_conf_headers_add(ahcf, &value[1], &value[2])
        != NGX_OK)
    {
        return ngx_mail_auth_http_conf_error();
    }

    return NGX_CONF_OK;
}
