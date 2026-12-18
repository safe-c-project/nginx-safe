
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


/*
 * Safe C port. The session is borrowed from its client connection (see
 * ngx_mail_safe.h): every handler starts from a connection, the client's or
 * the upstream's (whose data is the same session), and every path that may
 * close the client takes the client connection, never the session. The
 * proxy state is a block of the client's pool, reached through s->proxy.
 */


typedef struct {
    ngx_flag_t  enable;
    ngx_flag_t  pass_error_message;
    ngx_flag_t  xclient;
    ngx_flag_t  smtp_auth;
    ngx_uint_t  proxy_protocol;
    size_t      buffer_size;
    ngx_msec_t  timeout;
} ngx_mail_proxy_conf_t;


static void ngx_mail_proxy_block_read(ngx_event_t *rev);
static void ngx_mail_proxy_pop3_handler(ngx_event_t *rev);
static void ngx_mail_proxy_imap_handler(ngx_event_t *rev);
static void ngx_mail_proxy_smtp_handler(ngx_event_t *rev);
static void ngx_mail_proxy_write_handler(ngx_event_t *wev);
static ngx_int_t ngx_mail_proxy_send_proxy_protocol(ngx_connection_t *c);
static ngx_int_t ngx_mail_proxy_read_response(ngx_mail_session_t *s,
    ngx_uint_t state);
static void ngx_mail_proxy_handler(ngx_event_t *ev);
static ngx_connection_t *ngx_mail_proxy_side(ngx_connection_t *client,
    ngx_uint_t upstream);
static void ngx_mail_proxy_peer_error(ngx_event_t *ev);
static void ngx_mail_proxy_upstream_handler(ngx_event_t *ev);
static void ngx_mail_proxy_relay(ngx_connection_t *client,
    ngx_uint_t upstream, ngx_uint_t write, ngx_uint_t timedout,
    ngx_uint_t close);
static void ngx_mail_proxy_upstream_error(ngx_connection_t *c);
static void ngx_mail_proxy_internal_server_error(ngx_connection_t *c);
static void ngx_mail_proxy_close_session(ngx_connection_t *c);
static void *_Nullable ngx_mail_proxy_create_conf(ngx_conf_t *cf);
static char *_Nullable ngx_mail_proxy_merge_conf(ngx_conf_t *cf,
    void *parent, void *child);


/* nginx's module tables: read by nginx's configuration code, which is not
   checked; their initializers take addresses of string literals and of
   nginx's slot functions */
__unsafe static ngx_conf_enum_t  ngx_mail_proxy_protocol_versions[] = {
    { ngx_string("off"), 0 },
    { ngx_string("on"), 1 },
    { ngx_string("v2"), 2 },
    { ngx_null_string, 0 }
};


__unsafe static ngx_command_t  ngx_mail_proxy_commands[] = {

    { ngx_string("proxy"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_proxy_conf_t, enable),
      NULL },

    { ngx_string("proxy_buffer"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_proxy_conf_t, buffer_size),
      &ngx_conf_size_nonzero_post },

    { ngx_string("proxy_timeout"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_proxy_conf_t, timeout),
      NULL },

    { ngx_string("proxy_pass_error_message"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_proxy_conf_t, pass_error_message),
      NULL },

    { ngx_string("xclient"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_proxy_conf_t, xclient),
      NULL },

    { ngx_string("proxy_smtp_auth"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_proxy_conf_t, smtp_auth),
      NULL },

    { ngx_string("proxy_protocol"),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_proxy_conf_t, proxy_protocol),
      &ngx_mail_proxy_protocol_versions },

      ngx_null_command
};


__unsafe static ngx_mail_module_t  ngx_mail_proxy_module_ctx = {
    NULL,                                  /* protocol */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_mail_proxy_create_conf,            /* create server configuration */
    ngx_mail_proxy_merge_conf              /* merge server configuration */
};


__unsafe ngx_module_t  ngx_mail_proxy_module = {
    NGX_MODULE_V1,
    &ngx_mail_proxy_module_ctx,            /* module context */
    ngx_mail_proxy_commands,               /* module directives */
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


static const u_char  ngx_mail_proxy_smtp_auth_ok[] = "235 2.0.0 OK" CRLF;


NGX_MAIL_CONF_OF(ngx_mail_proxy_conf, ngx_mail_proxy_conf_t,
                 ngx_mail_proxy, srv)
NGX_CONF_OF(ngx_mail_proxy_conf_of, ngx_mail_proxy_conf_t)


/* the proxy state, a block of the client's pool (the pool-block rule
   refuses its peer connection's pointers) */
__unsafe static ngx_mail_proxy_ctx_t *_Nullable
ngx_mail_proxy_ctx_alloc(ngx_connection_t *c)
{
    return ngx_pcalloc(c->pool, sizeof(ngx_mail_proxy_ctx_t));
}


/* s->proxy is _Unchecked: set once, to a block of the same pool as s (p is
   _Unchecked too: the store is not followed, and p is a block of s's pool) */
static void
ngx_mail_proxy_set_ctx(ngx_mail_session_t *s,
    ngx_mail_proxy_ctx_t *_Unchecked p)
{
    s->proxy = p;
}


/* the proxy state of a session the proxy module runs: made by
   ngx_mail_proxy_init before any handler below is set */
static ngx_mail_proxy_ctx_t *
ngx_mail_proxy_ctx(const ngx_mail_session_t *s)
{
    ngx_mail_proxy_ctx_t  *_Nullable p;

    p = ngx_mail_session_proxy(s);
    if (p == NULL) {
        ngx_abort();
    }

    return p;
}


/* the upstream connection, open from ngx_event_connect_peer until
   ngx_mail_proxy_close_upstream takes it */
static ngx_connection_t *
ngx_mail_proxy_upstream(const ngx_mail_proxy_ctx_t *p)
{
    if (p->upstream.connection == NULL) {
        ngx_abort();
    }

    return p->upstream.connection;
}


/*
 * The session's upstream peer keeps pointers into addr (the auth_http
 * response's address, a block of the client's pool) and ngx_event_get_peer,
 * whose address is taken from nginx's header. It is found from c (its
 * proxy state is a block of c's session) so no borrow of c comes with it.
 */
__unsafe static void
ngx_mail_proxy_peer_init(ngx_connection_t *c, ngx_addr_t *addr)
{
    ngx_peer_connection_t  *peer;

    peer = &((ngx_mail_session_t *) c->data)->proxy->upstream;

    peer->sockaddr = addr->sockaddr;
    peer->socklen = addr->socklen;
    peer->name = &addr->name;
    peer->get = ngx_event_get_peer;
    peer->log = c->log;
    peer->log_error = NGX_ERROR_ERR;
}


/* the buffer is a block of the client's pool, as the proxy state is; the
   state is found from c (c is const as for ngx_mail_pnalloc) */
__unsafe static ngx_int_t
ngx_mail_proxy_buffer_create(const ngx_connection_t *c, size_t size)
{
    ngx_mail_proxy_ctx_t  *p;

    p = ((ngx_mail_session_t *) c->data)->proxy;
    p->buffer = ngx_create_temp_buf(c->pool, size);
    if (p->buffer == NULL) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* log->action = NULL: ngx_safe_log_set_action takes only literals */
static void
ngx_mail_proxy_clear_action(ngx_log_t *log)
{
    log->action = NULL;
}


/*
 * ngx_proxy_protocol_write and ngx_proxy_protocol_v2_write return the end
 * of the header they wrote into buf..buf + size, or null; this returns its
 * length, 0 for null
 */
__unsafe static size_t
ngx_mail_proxy_protocol_header(ngx_connection_t *c, ngx_uint_t version,
    u_char *__counted_by(size) buf, size_t size)
{
    u_char  *p;

    if (version == 2) {
        p = ngx_proxy_protocol_v2_write(c, buf, buf + size, NULL);

    } else {
        p = ngx_proxy_protocol_write(c, buf, buf + size);
    }

    if (p == NULL) {
        return 0;
    }

    return p - buf;
}


/* the free space of b, last..end: made from start, so it is bounded by end */
static u_char *__bidi_indexable
ngx_mail_proxy_buf_free_space(ngx_buf_t *b)
{
    return b->start + (b->last - b->start);
}


/* the bytes "%s" prints of buf: up to its first NUL */
static size_t
ngx_mail_proxy_cstr_len(const u_char *__counted_by(n) buf, size_t n)
{
    size_t  i;

    for (i = 0; i < n && buf[i] != '\0'; i++) {
        /* void */
    }

    return i;
}


/* ngx_strncmp(p, tag->data, tag->len) == 0 */
static ngx_uint_t
ngx_mail_proxy_tag_match(const u_char *__bidi_indexable p,
    const ngx_str_t *tag)
{
    size_t  i;

    for (i = 0; i < tag->len; i++) {
        if (p[i] != tag->data[i]) {
            return 0;
        }

        if (p[i] == '\0') {
            return 1;
        }
    }

    return 1;
}


void
ngx_mail_proxy_init(ngx_connection_t *c, ngx_addr_t *peer)
{
    ngx_int_t                  rc;
    ngx_connection_t          *u;
    ngx_mail_session_t        *s;
    ngx_mail_proxy_ctx_t      *_Nullable p;
    ngx_mail_proxy_conf_t     *pcf;
    ngx_mail_core_srv_conf_t  *cscf;

    ngx_safe_log_set_action(c->log, "connecting to upstream");

    s = ngx_mail_session(c);
    cscf = ngx_mail_core_srv_conf(s);

    p = ngx_mail_proxy_ctx_alloc(c);
    if (p == NULL) {
        ngx_mail_internal_server_error(c);
        return;
    }

    s = ngx_mail_session(c);
    ngx_mail_proxy_set_ctx(s, p);

    ngx_mail_proxy_peer_init(c, peer);

    /* peer_init changed the session */
    s = ngx_mail_session(c);
    p = ngx_mail_proxy_ctx(s);

    rc = ngx_event_connect_peer(&p->upstream);

    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
        ngx_mail_proxy_internal_server_error(c);
        return;
    }

    u = ngx_mail_proxy_upstream(p);

    cscf = ngx_mail_core_srv_conf(ngx_mail_session(c));
    ngx_safe_add_timer(u->read, cscf->timeout);

    ngx_mail_peer_attach(u, c, NULL);

    ngx_mail_set_event_handler(c->read, ngx_mail_proxy_block_read);
    ngx_mail_set_event_handler(u->write, ngx_mail_proxy_write_handler);

    pcf = ngx_mail_proxy_conf(s);

    if (ngx_mail_proxy_buffer_create(c, pcf->buffer_size)
        != NGX_OK)
    {
        ngx_mail_proxy_internal_server_error(c);
        return;
    }

    p->proxy_protocol = pcf->proxy_protocol;

    ngx_safe_str_shrink(&s->out, 0);

    switch (s->protocol) {

    case NGX_MAIL_POP3_PROTOCOL:
        ngx_mail_set_event_handler(u->read, ngx_mail_proxy_pop3_handler);
        s->mail_state = ngx_pop3_start;
        break;

    case NGX_MAIL_IMAP_PROTOCOL:
        ngx_mail_set_event_handler(u->read, ngx_mail_proxy_imap_handler);
        s->mail_state = ngx_imap_start;
        break;

    default: /* NGX_MAIL_SMTP_PROTOCOL */
        ngx_mail_set_event_handler(u->read, ngx_mail_proxy_smtp_handler);
        s->mail_state = ngx_smtp_start;
        break;
    }

    if (rc == NGX_AGAIN) {
        return;
    }

    ngx_mail_proxy_write_handler(u->write);
}


static void
ngx_mail_proxy_block_read(ngx_event_t *rev)
{
    ngx_connection_t  *c;

    c = ngx_safe_event_connection(rev);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail proxy block read");

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        /* the event call ended the borrow of c */
        c = ngx_safe_event_connection(rev);
        ngx_mail_proxy_close_session(c);
    }
}


/*
 * The upstream has replied to the last line sent and the session is logged
 * in: from here ngx_mail_proxy_handler moves bytes both ways.
 */
static void
ngx_mail_proxy_start(ngx_connection_t *c)
{
    ngx_connection_t       *u;
    ngx_mail_session_t     *s;
    ngx_mail_proxy_conf_t  *pcf;

    s = ngx_mail_session(c);
    u = ngx_mail_proxy_upstream(ngx_mail_proxy_ctx(s));

    ngx_mail_set_event_handler(c->read, ngx_mail_proxy_handler);
    ngx_mail_set_event_handler(c->write, ngx_mail_proxy_handler);
    ngx_mail_set_event_handler(u->read, ngx_mail_proxy_upstream_handler);
    ngx_mail_set_event_handler(u->write, ngx_mail_proxy_upstream_handler);

    pcf = ngx_mail_proxy_conf(s);
    ngx_safe_add_timer(c->read, pcf->timeout);

    /* each timer call ends the borrows of c's session, u among them */
    u = ngx_mail_proxy_side(c, 1);
    ngx_safe_del_timer(u->read);
    u = ngx_mail_proxy_side(c, 1);

    ngx_mail_proxy_clear_action(u->log);
    NGX_SAFE_LOG(NGX_LOG_INFO, u->log, 0, "client logged in");

    s = ngx_mail_session(c);

    if (s->buffer->pos < s->buffer->last || c->read->ready) {
        ngx_safe_post_event(u->write);
    }

    ngx_mail_proxy_handler(c->write);
}


/*
 * The end of the pop3/imap/smtp handlers: send line upstream and wait for
 * its reply in an empty buffer.
 */
static void
ngx_mail_proxy_send_line(ngx_connection_t *c, ngx_str_t *line)
{
    ngx_connection_t  *u;

    u = ngx_mail_proxy_side(c, 1);

    if (ngx_safe_connection_send(u, line->data, line->len)
        < (ssize_t) line->len)
    {
        /*
         * we treat the incomplete sending as NGX_ERROR
         * because it is very strange here
         */
        ngx_mail_proxy_internal_server_error(c);
        return;
    }

    if (ngx_handle_read_event(u->read, 0) != NGX_OK) {
        ngx_mail_proxy_internal_server_error(c);
        return;
    }

    ngx_safe_buf_set_data(ngx_mail_proxy_ctx(ngx_mail_session(c))->buffer,
                          0, 0);
}


static void
ngx_mail_proxy_pop3_handler(ngx_event_t *rev)
{
    u_char                *p;
    u_char                *_Nullable data;
    size_t                 len;
    ngx_int_t              rc;
    ngx_str_t              line;
    ngx_connection_t      *c, *u;
    ngx_mail_session_t    *s;

    u = ngx_safe_event_connection(rev);

    c = ngx_mail_peer_client(u);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(u);
        return;
    }

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                       "mail proxy pop3 auth handler");
    s = ngx_mail_session(c);

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, u->log, NGX_ETIMEDOUT,
                     "upstream timed out");
        u->timedout = 1;
        ngx_mail_proxy_peer_error(rev);
        return;
    }

    if (ngx_mail_proxy_ctx(s)->proxy_protocol) {
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy pop3 busy");

        if (ngx_handle_read_event(u->read, 0) != NGX_OK) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        return;
    }

    rc = ngx_mail_proxy_read_response(s, 0);

    if (rc == NGX_AGAIN) {
        if (ngx_handle_read_event(u->read, 0) != NGX_OK) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        return;
    }

    if (rc == NGX_ERROR) {
        ngx_mail_proxy_upstream_error(c);
        return;
    }

    switch (s->mail_state) {

    case ngx_pop3_start:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send user");

        ngx_safe_log_set_action(c->log, "sending user name to upstream");

        len = sizeof("USER ")  - 1 + s->login.len + 2;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        p = ngx_safe_cpymem(line.data, "USER ", sizeof("USER ") - 1);
        p = ngx_safe_cpymem(p, s->login.data, s->login.len);
        *p++ = CR; *p = LF;

        s->mail_state = ngx_pop3_user;
        break;

    case ngx_pop3_user:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send pass");

        ngx_safe_log_set_action(c->log, "sending password to upstream");

        len = sizeof("PASS ")  - 1 + s->passwd.len + 2;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        p = ngx_safe_cpymem(line.data, "PASS ", sizeof("PASS ") - 1);
        p = ngx_safe_cpymem(p, s->passwd.data, s->passwd.len);
        *p++ = CR; *p = LF;

        s->mail_state = ngx_pop3_passwd;
        break;

    case ngx_pop3_passwd:
        ngx_mail_proxy_start(c);
        return;

    default:
        /* not reached: mail_state is one of the above */
        ngx_mail_str_null(&line);
        break;
    }

    ngx_mail_proxy_send_line(c, &line);
}


static void
ngx_mail_proxy_imap_handler(ngx_event_t *rev)
{
    u_char                *p;
    u_char                *_Nullable data;
    size_t                 len, n;
    ngx_int_t              rc;
    ngx_str_t              line;
    ngx_connection_t      *c, *u;
    ngx_mail_session_t    *s;

    u = ngx_safe_event_connection(rev);

    c = ngx_mail_peer_client(u);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(u);
        return;
    }

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                       "mail proxy imap auth handler");
    s = ngx_mail_session(c);

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, u->log, NGX_ETIMEDOUT,
                     "upstream timed out");
        u->timedout = 1;
        ngx_mail_proxy_peer_error(rev);
        return;
    }

    if (ngx_mail_proxy_ctx(s)->proxy_protocol) {
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy imap busy");

        if (ngx_handle_read_event(u->read, 0) != NGX_OK) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        return;
    }

    rc = ngx_mail_proxy_read_response(s, s->mail_state);

    if (rc == NGX_AGAIN) {
        if (ngx_handle_read_event(u->read, 0) != NGX_OK) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        return;
    }

    if (rc == NGX_ERROR) {
        ngx_mail_proxy_upstream_error(c);
        return;
    }

    switch (s->mail_state) {

    case ngx_imap_start:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send login");

        ngx_safe_log_set_action(c->log, "sending LOGIN command to upstream");

        len = s->tag.len + sizeof("LOGIN ") - 1
              + 1 + NGX_SIZE_T_LEN + 1 + 2;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        NGX_SAFE_SNPRINTF(&n, data, len, "%VLOGIN {%uz}" CRLF,
                          NGX_SAFE_STR(&s->tag), NGX_SAFE_SIZE(s->login.len));
        ngx_safe_str_set(&line, data, n);

        s->mail_state = ngx_imap_login;
        break;

    case ngx_imap_login:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send user");

        ngx_safe_log_set_action(c->log, "sending user name to upstream");

        len = s->login.len + 1 + 1 + NGX_SIZE_T_LEN + 1 + 2;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        NGX_SAFE_SNPRINTF(&n, data, len, "%V {%uz}" CRLF,
                          NGX_SAFE_STR(&s->login),
                          NGX_SAFE_SIZE(s->passwd.len));
        ngx_safe_str_set(&line, data, n);

        s->mail_state = ngx_imap_user;
        break;

    case ngx_imap_user:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send passwd");

        ngx_safe_log_set_action(c->log, "sending password to upstream");

        len = s->passwd.len + 2;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        p = ngx_safe_cpymem(line.data, s->passwd.data, s->passwd.len);
        *p++ = CR; *p = LF;

        s->mail_state = ngx_imap_passwd;
        break;

    case ngx_imap_passwd:
        ngx_mail_proxy_start(c);
        return;

    default:
        /* not reached: mail_state is one of the above */
        ngx_mail_str_null(&line);
        break;
    }

    ngx_mail_proxy_send_line(c, &line);
}


static void
ngx_mail_proxy_smtp_handler(ngx_event_t *rev)
{
    u_char                    *p, *q;
    u_char                    *_Nullable data, *_Nullable adata;
    size_t                     len, alen, elen, n;
    ngx_int_t                  rc;
    ngx_str_t                  line, auth, encoded;
    ngx_buf_t                 *b;
    uintptr_t                  esc;
    ngx_connection_t          *c, *u;
    ngx_mail_session_t        *s;
    ngx_mail_proxy_conf_t     *pcf;
    ngx_mail_core_srv_conf_t  *cscf;

    u = ngx_safe_event_connection(rev);

    c = ngx_mail_peer_client(u);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(u);
        return;
    }

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                       "mail proxy smtp auth handler");
    s = ngx_mail_session(c);

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, u->log, NGX_ETIMEDOUT,
                     "upstream timed out");
        u->timedout = 1;
        ngx_mail_proxy_peer_error(rev);
        return;
    }

    if (ngx_mail_proxy_ctx(s)->proxy_protocol) {
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy smtp busy");

        if (ngx_handle_read_event(u->read, 0) != NGX_OK) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        return;
    }

    rc = ngx_mail_proxy_read_response(s, s->mail_state);

    if (rc == NGX_AGAIN) {
        if (ngx_handle_read_event(u->read, 0) != NGX_OK) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        return;
    }

    if (rc == NGX_ERROR) {
        ngx_mail_proxy_upstream_error(c);
        return;
    }

    switch (s->mail_state) {

    case ngx_smtp_start:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send ehlo");

        ngx_safe_log_set_action(c->log, "sending HELO/EHLO to upstream");

        cscf = ngx_mail_core_srv_conf(s);

        len = sizeof("HELO ")  - 1 + cscf->server_name.len + 2;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        pcf = ngx_mail_proxy_conf(s);

        if (s->esmtp || pcf->xclient) {
            p = ngx_safe_cpymem(line.data, "EHLO ", sizeof("HELO ") - 1);

        } else {
            p = ngx_safe_cpymem(line.data, "HELO ", sizeof("HELO ") - 1);
        }

        p = ngx_safe_cpymem(p, cscf->server_name.data,
                            cscf->server_name.len);
        *p++ = CR; *p = LF;

        if (pcf->xclient) {
            s->mail_state = ngx_smtp_helo_xclient;

        } else if (s->auth_method == NGX_MAIL_AUTH_NONE) {
            s->mail_state = ngx_smtp_helo_from;

        } else if (pcf->smtp_auth) {
            s->mail_state = ngx_smtp_helo_auth;

        } else {
            s->mail_state = ngx_smtp_helo;
        }

        break;

    case ngx_smtp_helo_xclient:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send xclient");

        ngx_safe_log_set_action(c->log, "sending XCLIENT to upstream");

        len = sizeof("XCLIENT ADDR= LOGIN= NAME="
                     CRLF) - 1
              + c->addr_text.len + s->login.len + s->host.len;

        esc = ngx_escape_uri(NULL, s->login.data, s->login.len,
                             NGX_ESCAPE_MAIL_XTEXT);
        len += esc * 2;

#if (NGX_HAVE_INET6)
        if (ngx_safe_connection_sockaddr(c)->sa_family == AF_INET6) {
            len += sizeof("IPV6:") - 1;
        }
#endif

        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        p = ngx_safe_cpymem(line.data, "XCLIENT ADDR=",
                            sizeof("XCLIENT ADDR=") - 1);

#if (NGX_HAVE_INET6)
        if (ngx_safe_connection_sockaddr(c)->sa_family == AF_INET6) {
            p = ngx_safe_cpymem(p, "IPV6:", sizeof("IPV6:") - 1);
        }
#endif

        p = ngx_safe_cpymem(p, c->addr_text.data, c->addr_text.len);

        pcf = ngx_mail_proxy_conf(s);

        if (s->login.len && !pcf->smtp_auth) {
            p = ngx_safe_cpymem(p, " LOGIN=", sizeof(" LOGIN=") - 1);

            if (esc == 0) {
                p = ngx_safe_cpymem(p, s->login.data, s->login.len);

            } else {
                /* the escaped login is its bytes plus 2 for each of the
                   esc bytes escaped as "+XX" */
                (void) ngx_escape_uri(p, s->login.data, s->login.len,
                                      NGX_ESCAPE_MAIL_XTEXT);
                p += s->login.len + esc * 2;
            }
        }

        p = ngx_safe_cpymem(p, " NAME=", sizeof(" NAME=") - 1);
        p = ngx_safe_cpymem(p, s->host.data, s->host.len);

        *p++ = CR; *p++ = LF;

        ngx_safe_str_shrink(&line, p - line.data);

        if (s->smtp_helo.len) {
            s->mail_state = ngx_smtp_xclient_helo;

        } else if (s->auth_method == NGX_MAIL_AUTH_NONE) {
            s->mail_state = ngx_smtp_xclient_from;

        } else if (pcf->smtp_auth) {
            s->mail_state = ngx_smtp_xclient_auth;

        } else {
            s->mail_state = ngx_smtp_xclient;
        }

        break;

    case ngx_smtp_xclient_helo:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send client ehlo");

        ngx_safe_log_set_action(c->log,
                                "sending client HELO/EHLO to upstream");

        len = sizeof("HELO " CRLF) - 1 + s->smtp_helo.len;

        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        if (s->esmtp) {
            NGX_SAFE_SNPRINTF(&n, data, len, "EHLO %V" CRLF,
                              NGX_SAFE_STR(&s->smtp_helo));

        } else {
            NGX_SAFE_SNPRINTF(&n, data, len, "HELO %V" CRLF,
                              NGX_SAFE_STR(&s->smtp_helo));
        }

        ngx_safe_str_set(&line, data, n);

        pcf = ngx_mail_proxy_conf(s);

        if (s->auth_method == NGX_MAIL_AUTH_NONE) {
            s->mail_state = ngx_smtp_helo_from;

        } else if (pcf->smtp_auth) {
            s->mail_state = ngx_smtp_helo_auth;

        } else {
            s->mail_state = ngx_smtp_helo;
        }

        break;

    case ngx_smtp_helo_auth:
    case ngx_smtp_xclient_auth:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send auth");

        ngx_safe_log_set_action(c->log, "sending AUTH to upstream");

        if (s->passwd.data == NULL) {
            NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0, "no password available");
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        alen = 1 + s->login.len + 1 + s->passwd.len;
        adata = ngx_mail_pnalloc(c, alen);
        if (adata == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&auth, adata, alen);

        /* "%Z%V%Z%V": NUL, login, NUL, password */
        q = auth.data;
        *q++ = '\0';
        q = ngx_safe_cpymem(q, s->login.data, s->login.len);
        *q++ = '\0';
        (void) ngx_safe_cpymem(q, s->passwd.data, s->passwd.len);

        elen = ngx_base64_encoded_length(auth.len);
        len = sizeof("AUTH PLAIN " CRLF) - 1 + elen;

        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        p = ngx_safe_cpymem(line.data, "AUTH PLAIN ",
                            sizeof("AUTH PLAIN ") - 1);

        ngx_safe_str_set(&encoded, p, elen);

        ngx_encode_base64(&encoded, &auth);

        p += encoded.len;
        *p++ = CR; *p = LF;

        s->mail_state = ngx_smtp_auth_plain;

        break;

    case ngx_smtp_helo_from:
    case ngx_smtp_xclient_from:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send mail from");

        ngx_safe_log_set_action(c->log, "sending MAIL FROM to upstream");

        len = s->smtp_from.len + sizeof(CRLF) - 1;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        p = ngx_safe_cpymem(line.data, s->smtp_from.data, s->smtp_from.len);
        *p++ = CR; *p = LF;

        s->mail_state = ngx_smtp_from;

        break;

    case ngx_smtp_from:
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                           "mail proxy send rcpt to");

        ngx_safe_log_set_action(c->log, "sending RCPT TO to upstream");

        len = s->smtp_to.len + sizeof(CRLF) - 1;
        data = ngx_mail_pnalloc(c, len);
        if (data == NULL) {
            ngx_mail_proxy_peer_error(rev);
            return;
        }

        ngx_safe_str_set(&line, data, len);

        p = ngx_safe_cpymem(line.data, s->smtp_to.data, s->smtp_to.len);
        *p++ = CR; *p = LF;

        s->mail_state = ngx_smtp_to;

        break;

    case ngx_smtp_helo:
    case ngx_smtp_xclient:
    case ngx_smtp_auth_plain:
    case ngx_smtp_to:

        b = ngx_mail_proxy_ctx(s)->buffer;

        if (s->auth_method == NGX_MAIL_AUTH_NONE) {
            ngx_safe_buf_set_data(b, 0, b->last - b->start);

        } else {
            (void) ngx_safe_cpymem(b->start, ngx_mail_proxy_smtp_auth_ok,
                                   sizeof(ngx_mail_proxy_smtp_auth_ok) - 1);
            ngx_safe_buf_set_data(b, b->pos - b->start,
                                  sizeof(ngx_mail_proxy_smtp_auth_ok) - 1);
        }

        ngx_mail_proxy_start(c);
        return;

    default:
        /* not reached: mail_state is one of the above */
        ngx_mail_str_null(&line);
        break;
    }

    ngx_mail_proxy_send_line(c, &line);
}


static void
ngx_mail_proxy_write_handler(ngx_event_t *wev)
{
    ngx_connection_t  *c, *u;

    u = ngx_safe_event_connection(wev);

    c = ngx_mail_peer_client(u);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(u);
        return;
    }

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, u->log, 0,
                       "mail proxy write handler");

    if (ngx_mail_proxy_ctx(ngx_mail_session(c))->proxy_protocol) {
        if (ngx_mail_proxy_send_proxy_protocol(c) != NGX_OK) {
            return;
        }

        ngx_mail_proxy_ctx(ngx_mail_session(c))->proxy_protocol = 0;
    }

    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_mail_proxy_peer_error(wev);
        return;
    }

    u = ngx_safe_event_connection(wev);

    if (u->read->ready) {
        ngx_safe_post_event(u->read);
    }
}


static ngx_int_t
ngx_mail_proxy_send_proxy_protocol(ngx_connection_t *c)
{
    size_t                 size;
    ssize_t                n;
    ngx_connection_t      *u;
    ngx_mail_proxy_ctx_t  *p;
    u_char                 buf[NGX_PROXY_PROTOCOL_MAX_HEADER];

    ngx_safe_log_set_action(c->log,
                            "sending PROXY protocol header to upstream");

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail proxy send PROXY protocol header");

    p = ngx_mail_proxy_ctx(ngx_mail_session(c));

    size = ngx_mail_proxy_protocol_header(c, p->proxy_protocol, buf,
                                          sizeof(buf));

    if (size == 0) {
        ngx_mail_proxy_internal_server_error(c);
        return NGX_ERROR;
    }

    u = ngx_mail_proxy_upstream(ngx_mail_proxy_ctx(ngx_mail_session(c)));

    n = ngx_safe_connection_send(u, buf, size);

    if (n == NGX_AGAIN) {
        if (ngx_handle_write_event(u->write, 0) != NGX_OK) {
            ngx_mail_proxy_internal_server_error(c);
            return NGX_ERROR;
        }

        return NGX_AGAIN;
    }

    if (n == NGX_ERROR) {
        ngx_mail_proxy_internal_server_error(c);
        return NGX_ERROR;
    }

    if (n != (ssize_t) size) {

        /*
         * PROXY protocol specification:
         * The sender must always ensure that the header
         * is sent at once, so that the transport layer
         * maintains atomicity along the path to the receiver.
         */

        NGX_SAFE_LOG(NGX_LOG_ERR, c->log, 0,
                     "could not send PROXY protocol header at once");

        ngx_mail_proxy_internal_server_error(c);

        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * The buffer's bytes are read through offsets from b->start (pos, last,
 * end), so every read is checked against the buffer.
 */
static ngx_int_t
ngx_mail_proxy_read_response(ngx_mail_session_t *s, ngx_uint_t state)
{
    u_char                 *start;
    size_t                  pos, last, end, i;
    ssize_t                 n, m;
    ngx_buf_t              *b;
    ngx_connection_t       *u;
    ngx_mail_proxy_ctx_t   *ctx;
    ngx_mail_proxy_conf_t  *pcf;

    ngx_safe_log_set_action(ngx_mail_session_log(s),
                            "reading response from upstream");

    ctx = ngx_mail_proxy_ctx(s);
    b = ctx->buffer;
    u = ngx_mail_proxy_upstream(ctx);

    n = ngx_safe_connection_recv(u, ngx_mail_proxy_buf_free_space(b),
                                 b->end - b->last);

    if (n == NGX_ERROR || n == 0) {
        return NGX_ERROR;
    }

    if (n == NGX_AGAIN) {
        return NGX_AGAIN;
    }

    ngx_safe_buf_set_data(b, b->pos - b->start, (b->last - b->start) + n);

    start = b->start;
    pos = b->pos - b->start;
    last = b->last - b->start;
    end = b->end - b->start;

    if (last - pos < 4) {
        return NGX_AGAIN;
    }

    if (start[last - 2] != CR || start[last - 1] != LF) {
        if (last == end) {
            start[last - 1] = '\0';
            NGX_SAFE_LOG(NGX_LOG_ERR, ngx_mail_session_log(s), 0,
                         "upstream sent too long response line: \"%*s\"",
                         NGX_SAFE_BYTES(start + pos,
                                        ngx_mail_proxy_cstr_len(start + pos,
                                                                last - pos)));
            return NGX_ERROR;
        }

        return NGX_AGAIN;
    }

    i = pos;

    switch (s->protocol) {

    case NGX_MAIL_POP3_PROTOCOL:
        if (start[i] == '+' && start[i + 1] == 'O' && start[i + 2] == 'K') {
            return NGX_OK;
        }
        break;

    case NGX_MAIL_IMAP_PROTOCOL:
        switch (state) {

        case ngx_imap_start:
            if (start[i] == '*' && start[i + 1] == ' '
                && start[i + 2] == 'O' && start[i + 3] == 'K')
            {
                return NGX_OK;
            }
            break;

        case ngx_imap_login:
        case ngx_imap_user:
            if (start[i] == '+') {
                return NGX_OK;
            }
            break;

        case ngx_imap_passwd:

            /*
             * untagged CAPABILITY response (draft-crispin-imapv-16),
             * known to be sent by SmarterMail and Gmail
             */

            if (start[i] == '*' && start[i + 1] == ' ') {
                i += 2;

                while (i < last - 1) {
                    if (start[i] == CR && start[i + 1] == LF) {
                        i += 2;
                        break;
                    }

                    i++;
                }

                if (last - i < 4) {
                    return NGX_AGAIN;
                }
            }

            if (ngx_mail_proxy_tag_match(start + i, &s->tag)) {
                i += s->tag.len;
                if (start[i] == 'O' && start[i + 1] == 'K') {
                    return NGX_OK;
                }
            }

            break;
        }

        break;

    default: /* NGX_MAIL_SMTP_PROTOCOL */

        if (start[i + 3] == '-') {
            /* multiline reply, check if we got last line */

            m = (ssize_t) last - (ssize_t) (sizeof(CRLF "200" CRLF) - 1);

            while (m > (ssize_t) i) {
                if (start[m] == CR && start[m + 1] == LF) {
                    break;
                }

                m--;
            }

            if (m <= (ssize_t) i || start[m + 5] == '-') {
                return NGX_AGAIN;
            }
        }

        switch (state) {

        case ngx_smtp_start:
            if (start[i] == '2' && start[i + 1] == '2' && start[i + 2] == '0')
            {
                return NGX_OK;
            }
            break;

        case ngx_smtp_helo:
        case ngx_smtp_helo_xclient:
        case ngx_smtp_helo_from:
        case ngx_smtp_helo_auth:
        case ngx_smtp_from:
            if (start[i] == '2' && start[i + 1] == '5' && start[i + 2] == '0')
            {
                return NGX_OK;
            }
            break;

        case ngx_smtp_xclient:
        case ngx_smtp_xclient_from:
        case ngx_smtp_xclient_helo:
        case ngx_smtp_xclient_auth:
            if (start[i] == '2'
                && (start[i + 1] == '2' || start[i + 1] == '5')
                && start[i + 2] == '0')
            {
                return NGX_OK;
            }
            break;

        case ngx_smtp_auth_plain:
            if (start[i] == '2' && start[i + 1] == '3' && start[i + 2] == '5')
            {
                return NGX_OK;
            }
            break;

        case ngx_smtp_to:
            return NGX_OK;
        }

        break;
    }

    pcf = ngx_mail_proxy_conf(s);

    if (pcf->pass_error_message == 0) {
        start[last - 2] = '\0';
        NGX_SAFE_LOG(NGX_LOG_ERR, ngx_mail_session_log(s), 0,
                     "upstream sent invalid response: \"%*s\"",
                     NGX_SAFE_BYTES(start + i,
                                    ngx_mail_proxy_cstr_len(start + i,
                                                            last - i)));
        return NGX_ERROR;
    }

    NGX_SAFE_LOG(NGX_LOG_INFO, ngx_mail_session_log(s), 0,
                 "upstream sent invalid response: \"%*s\"",
                 NGX_SAFE_BYTES(start + i, last - i - 2));

    ngx_safe_str_set(&s->out, start + pos, last - pos);

    return NGX_ERROR;
}


static void
ngx_mail_proxy_set_proxying_action(const ngx_log_t *log, ngx_uint_t to_client,
    ngx_uint_t sending)
{
    if (to_client) {
        if (sending) {
            ngx_safe_log_set_action(log, "proxying and sending to client");

        } else {
            ngx_safe_log_set_action(log, "proxying and reading from upstream");
        }

    } else {
        if (sending) {
            ngx_safe_log_set_action(log, "proxying and sending to upstream");

        } else {
            ngx_safe_log_set_action(log, "proxying and reading from client");
        }
    }
}


/* the client's events once proxying */
static void
ngx_mail_proxy_handler(ngx_event_t *ev)
{
    ngx_connection_t  *c;

    c = ngx_safe_event_connection(ev);

    ngx_mail_proxy_relay(c, 0, ev->write, ev->timedout, c->close);
}


/* the upstream's events once proxying; it finds the client by its handle */
static void
ngx_mail_proxy_upstream_handler(ngx_event_t *ev)
{
    ngx_connection_t  *_Nullable client, *u;

    u = ngx_safe_event_connection(ev);

    client = ngx_mail_peer_client(u);
    if (client == NULL) {
        ngx_mail_peer_close_orphan(u);
        return;
    }

    ngx_mail_proxy_relay(client, 1, ev->write, ev->timedout, u->close);
}


/* the client, or its upstream: found again after a call that changed one of
   their events, which ends the borrows of the client's session */
static ngx_connection_t *
ngx_mail_proxy_side(ngx_connection_t *client, ngx_uint_t upstream)
{
    if (!upstream) {
        return client;
    }

    return ngx_mail_proxy_upstream(ngx_mail_proxy_ctx(ngx_mail_session(client)));
}


/*
 * An event of the client (upstream == 0) or of the upstream, whose flags are
 * write, timedout and its connection's close. The upstream logs to its
 * client's log (ngx_mail_proxy_peer_init), so client->log is nginx's c->log.
 */
static void
ngx_mail_proxy_relay(ngx_connection_t *client, ngx_uint_t upstream,
    ngx_uint_t write, ngx_uint_t timedout, ngx_uint_t close)
{
    size_t                 size;
    ssize_t                n;
    ngx_buf_t             *b;
    ngx_uint_t             do_write, to_client;
    ngx_connection_t      *u, *src, *dst;
    ngx_mail_session_t    *s;
    ngx_mail_proxy_ctx_t  *p;
    ngx_mail_proxy_conf_t *pcf;

    s = ngx_mail_session(client);
    p = ngx_mail_proxy_ctx(s);
    u = ngx_mail_proxy_upstream(p);

    if (timedout || close) {
        ngx_safe_log_set_action(client->log, "proxying");

        if (close) {
            NGX_SAFE_LOG(NGX_LOG_INFO, client->log, 0, "shutdown timeout");

        } else if (!upstream) {
            NGX_SAFE_LOG(NGX_LOG_INFO, client->log, NGX_ETIMEDOUT,
                         "client timed out");
            client->timedout = 1;

        } else {
            NGX_SAFE_LOG(NGX_LOG_INFO, client->log, NGX_ETIMEDOUT,
                         "upstream timed out");
        }

        ngx_mail_proxy_close_session(client);
        return;
    }

    /* the client's write event and the upstream's read event move bytes
       from the upstream to the client, in the proxy buffer */
    to_client = (!upstream == (write != 0));

    if (to_client) {
        src = u;
        dst = client;
        b = p->buffer;

    } else {
        src = client;
        dst = u;
        b = s->buffer;
    }

    do_write = write ? 1 : 0;

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, client->log, 0,
                       "mail proxy handler: %ui, #%d > #%d",
                       NGX_SAFE_UINT(do_write), NGX_SAFE_CINT(src->fd),
                       NGX_SAFE_CINT(dst->fd));

    for ( ;; ) {

        if (do_write) {

            size = b->last - b->pos;

            if (size && dst->write->ready) {
                ngx_mail_proxy_set_proxying_action(client->log, to_client, 1);

                n = ngx_safe_connection_send(dst, b->pos, size);

                if (n == NGX_ERROR) {
                    ngx_mail_proxy_close_session(client);
                    return;
                }

                if (n > 0) {
                    ngx_safe_buf_set_data(b, (b->pos - b->start) + n,
                                          b->last - b->start);

                    if (b->pos == b->last) {
                        ngx_safe_buf_set_data(b, 0, 0);
                    }
                }
            }
        }

        size = b->end - b->last;

        if (size && src->read->ready) {
            ngx_mail_proxy_set_proxying_action(client->log, to_client, 0);

            n = ngx_safe_connection_recv(src, ngx_mail_proxy_buf_free_space(b),
                                         size);

            if (n == NGX_AGAIN || n == 0) {
                break;
            }

            if (n > 0) {
                do_write = 1;
                ngx_safe_buf_set_data(b, b->pos - b->start,
                                      (b->last - b->start) + n);

                continue;
            }

            if (n == NGX_ERROR) {
                src->read->eof = 1;
            }
        }

        break;
    }

    ngx_safe_log_set_action(client->log, "proxying");

    if ((client->read->eof && s->buffer->pos == s->buffer->last)
        || (u->read->eof && p->buffer->pos == p->buffer->last)
        || (client->read->eof && u->read->eof))
    {
        ngx_mail_proxy_clear_action(client->log);
        NGX_SAFE_LOG(NGX_LOG_INFO, client->log, 0, "proxied session done");
        ngx_safe_log_set_action(client->log, "proxying");

        ngx_mail_proxy_close_session(client);
        return;
    }

    /* dst is the upstream when the bytes go to it, src when they come from
       it; each is found again after the call before */
    if (ngx_handle_write_event(ngx_mail_proxy_side(client, !to_client)->write,
                               0)
        != NGX_OK
        || ngx_handle_read_event(ngx_mail_proxy_side(client, !to_client)->read,
                                 0)
           != NGX_OK
        || ngx_handle_write_event(ngx_mail_proxy_side(client, to_client)->write,
                                  0)
           != NGX_OK
        || ngx_handle_read_event(ngx_mail_proxy_side(client, to_client)->read,
                                 0)
           != NGX_OK)
    {
        ngx_mail_proxy_close_session(client);
        return;
    }

    if (!upstream) {
        pcf = ngx_mail_proxy_conf(ngx_mail_session(client));
        ngx_safe_add_timer(client->read, pcf->timeout);
    }
}


/* the internal error from an event of the upstream: its client is found
   again, since a call that changed the event ended the borrow */
static void
ngx_mail_proxy_peer_error(ngx_event_t *ev)
{
    ngx_connection_t  *_Nullable c, *u;

    u = ngx_safe_event_connection(ev);
    c = ngx_mail_peer_client(u);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(u);
        return;
    }

    ngx_mail_proxy_internal_server_error(c);
}


/*
 * Closes the upstream connection, if it is open, and forgets it: nginx left
 * s->proxy->upstream.connection pointing at the closed connection, which a
 * later closer of the same session (ngx_mail_proxy_block_read, once an
 * error reply could not be sent at once) would close again.
 */
static void
ngx_mail_proxy_close_upstream(ngx_connection_t *c)
{
    ngx_connection_t      *_Nullable u;
    ngx_mail_proxy_ctx_t  *p;

    p = ngx_mail_proxy_ctx(ngx_mail_session(c));

    u = p->upstream.connection;

    if (u) {
        NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                           "close mail proxy connection: %d",
                           NGX_SAFE_CINT(u->fd));

        ngx_close_connection(u);

        p->upstream.connection = NULL;
    }
}


static void
ngx_mail_proxy_upstream_error(ngx_connection_t *c)
{
    ngx_mail_session_t  *s;

    ngx_mail_proxy_close_upstream(c);

    s = ngx_mail_session(c);

    if (s->out.len == 0) {
        ngx_mail_internal_server_error(c);
        return;
    }

    s->quit = 1;
    ngx_mail_send_conn(c);
}


static void
ngx_mail_proxy_internal_server_error(ngx_connection_t *c)
{
    ngx_mail_proxy_close_upstream(c);

    ngx_mail_internal_server_error(c);
}


static void
ngx_mail_proxy_close_session(ngx_connection_t *c)
{
    ngx_mail_proxy_close_upstream(c);

    ngx_mail_close_connection(c);
}


static void *_Nullable
ngx_mail_proxy_create_conf(ngx_conf_t *cf)
{
    ngx_mail_proxy_conf_t  *_Nullable pcf;

    pcf = ngx_pcalloc(cf->pool, sizeof(ngx_mail_proxy_conf_t));
    if (pcf == NULL) {
        return NULL;
    }

    pcf->enable = NGX_CONF_UNSET;
    pcf->pass_error_message = NGX_CONF_UNSET;
    pcf->xclient = NGX_CONF_UNSET;
    pcf->smtp_auth = NGX_CONF_UNSET;
    pcf->proxy_protocol = NGX_CONF_UNSET_UINT;
    pcf->buffer_size = NGX_CONF_UNSET_SIZE;
    pcf->timeout = NGX_CONF_UNSET_MSEC;

    return ngx_mail_proxy_conf_of_to_void(pcf);
}


/* ngx_pagesize is set once at startup, before any configuration is read */
static size_t
ngx_mail_proxy_pagesize(void)
{
    __unsafe {
        return ngx_pagesize;
    }
}


static char *_Nullable
ngx_mail_proxy_merge_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_mail_proxy_conf_t *prev = ngx_mail_proxy_conf_of(parent);
    ngx_mail_proxy_conf_t *conf = ngx_mail_proxy_conf_of(child);

    ngx_conf_merge_value(conf->enable, prev->enable, 0);
    ngx_conf_merge_value(conf->pass_error_message, prev->pass_error_message, 0);
    ngx_conf_merge_value(conf->xclient, prev->xclient, 1);
    ngx_conf_merge_value(conf->smtp_auth, prev->smtp_auth, 0);
    ngx_conf_merge_uint_value(conf->proxy_protocol, prev->proxy_protocol, 0);
    ngx_conf_merge_size_value(conf->buffer_size, prev->buffer_size,
                              ngx_mail_proxy_pagesize());
    ngx_conf_merge_msec_value(conf->timeout, prev->timeout, 24 * 60 * 60000);

    return NGX_CONF_OK;
}
