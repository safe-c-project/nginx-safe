
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_mail.h>
#include "ngx_mail_safe.h"


static void ngx_mail_proxy_protocol_handler(ngx_event_t *rev);
static void ngx_mail_init_session_handler(ngx_event_t *rev);
static void ngx_mail_init_session(ngx_connection_t *c);

#if (NGX_MAIL_SSL)
static void ngx_mail_ssl_init_connection(ngx_ssl_t *ssl, ngx_connection_t *c);
static void ngx_mail_ssl_handshake_handler(ngx_connection_t *c);
static ngx_int_t ngx_mail_verify_cert(ngx_mail_session_t *s,
    ngx_connection_t *c);
#endif


NGX_LOG_DATA_OF(ngx_mail_log_ctx, ngx_mail_log_ctx_t)


/* a mail listening's servers is its port (ngx_mail_add_addrs) */
__unsafe static ngx_mail_port_t *
ngx_mail_listening_port(ngx_listening_t *ls)
{
    return ls->servers;
}


/* port->addrs is naddrs of ngx_mail_in_addr_t, or on an IPv6 port of
   ngx_mail_in6_addr_t (ngx_mail_add_addrs, ngx_mail_add_addrs6) */
__unsafe static ngx_mail_in_addr_t *__bidi_indexable
ngx_mail_port_addrs(const ngx_mail_port_t *port)
{
    return __unsafe_forge_bidi_indexable(ngx_mail_in_addr_t *, port->addrs,
                                 port->naddrs * sizeof(ngx_mail_in_addr_t));
}


#if (NGX_HAVE_INET6)
__unsafe static ngx_mail_in6_addr_t *__bidi_indexable
ngx_mail_port_addrs6(const ngx_mail_port_t *port)
{
    return __unsafe_forge_bidi_indexable(ngx_mail_in6_addr_t *, port->addrs,
                                 port->naddrs * sizeof(ngx_mail_in6_addr_t));
}
#endif


#if (NGX_HAVE_INET6)
/* in6_addr is a union of byte, short and int arrays; compared as its bytes */
__unsafe static ngx_uint_t
ngx_mail_in6_addr_eq(const struct in6_addr *a, const struct in6_addr *b)
{
    return ngx_memcmp(a, b, 16) == 0;
}
#endif


/*
 * A new zeroed session in c's pool. The pool-block rule refuses a struct with
 * nginx's plain pointers in it (it cannot tell they own nothing); the
 * session's pointers all point to blocks of c->pool or to configuration. c is
 * const as for ngx_mail_pnalloc.
 */
__unsafe static ngx_mail_session_t *_Nullable
ngx_mail_session_alloc(const ngx_connection_t *c)
{
    return ngx_pcalloc(c->pool, sizeof(ngx_mail_session_t));
}


/* nginx's macro copies the configured log's file, writer and level (the
   session's server's error_log, found from c) into the connection's log;
   ngx_log_t is not restated */
__unsafe static void
ngx_mail_set_connection_log(ngx_connection_t *c)
{
    ngx_set_connection_log(c, ngx_mail_core_srv_conf(c->data)->error_log);
}


/* the log handler's context, in c's pool; the same rule as the session's (c is
   const as for ngx_mail_pnalloc) */
__unsafe static ngx_mail_log_ctx_t *_Nullable
ngx_mail_log_ctx_alloc(const ngx_connection_t *c)
{
    return ngx_palloc(c->pool, sizeof(ngx_mail_log_ctx_t));
}


/* the protocol's handlers take the session and its connection: a call
   through the protocol's function pointers, with the session c->data */
__unsafe static void
ngx_mail_protocol_init_session(ngx_connection_t *c)
{
    ngx_mail_core_srv_conf(c->data)->protocol->init_session(c->data, c);
}


__unsafe static ngx_int_t
ngx_mail_protocol_parse_command(ngx_mail_session_t *s)
{
    return ngx_mail_core_srv_conf(s)->protocol->parse_command(s);
}


/* ngx_mail_send and the log handler are this program's functions, declared in
   nginx's header; stored by name */
__unsafe static void
ngx_mail_set_send_handler(const ngx_event_t *wev)
{
    /* const as in ngx_mail_set_event_handler */
    ((ngx_event_t *) wev)->handler = ngx_mail_send;
}


__unsafe static void
ngx_mail_set_log_handler(const ngx_log_t *log)
{
    /* const as in ngx_mail_set_event_handler */
    ((ngx_log_t *) log)->handler = ngx_mail_log_error;
}


/* the session's array of module contexts, ngx_mail_max_module of them;
   ngx_mail_max_module is set at configuration, before workers start. c is
   const as for ngx_mail_pnalloc; s->ctx is _Unchecked, so the store changes
   no owner */
__unsafe static ngx_int_t
ngx_mail_session_alloc_ctx(const ngx_connection_t *c)
{
    ngx_mail_session_t  *s;

    s = (ngx_mail_session_t *) c->data;
    s->ctx = ngx_pcalloc(c->pool, sizeof(void *) * ngx_mail_max_module);

    return s->ctx == NULL ? NGX_ERROR : NGX_OK;
}


/*
 * ngx_proxy_protocol_read returns the end of the header in buf as a plain
 * pointer, or null; here its length, or -1
 */
__unsafe static ssize_t
ngx_mail_proxy_protocol_read(ngx_connection_t *c, u_char *__counted_by(n) buf,
    size_t n)
{
    u_char  *p;

    p = ngx_proxy_protocol_read(c, buf, buf + n);

    return p == NULL ? -1 : p - buf;
}


/*
 * The read buffer's free space, last..end, as a pointer made from start, so
 * it is bounded by end
 */
static u_char *__bidi_indexable
ngx_mail_buf_free_space(ngx_buf_t *b)
{
    return b->start + (b->last - b->start);
}


void
ngx_mail_init_connection(ngx_connection_t *c)
{
    size_t                     len;
    ngx_uint_t                 i;
    ngx_event_t               *rev;
    ngx_mail_port_t           *port;
    struct sockaddr           *sa;
    struct sockaddr_in        *sin;
    ngx_mail_log_ctx_t        *ctx;
    ngx_mail_in_addr_t        *addr;
    ngx_mail_session_t        *s;
    ngx_mail_addr_conf_t      *addr_conf;
    ngx_uint_t                 proxy_protocol;
    ngx_mail_core_srv_conf_t  *cscf;
    u_char                     text[NGX_SOCKADDR_STRLEN];
#if (NGX_HAVE_INET6)
    struct sockaddr_in6       *sin6;
    ngx_mail_in6_addr_t       *addr6;
#endif


    /* find the server configuration for the address:port */

    port = ngx_mail_listening_port(c->listening);

    if (port->naddrs > 1) {

        /*
         * There are several addresses on this port and one of them
         * is the "*:port" wildcard so getsockname() is needed to determine
         * the server address.
         */

        if (ngx_connection_local_sockaddr(c, NULL, 0) != NGX_OK) {
            ngx_mail_close_connection(c);
            return;
        }

        /* getsockname changed c */
        port = ngx_mail_listening_port(c->listening);

        sa = ngx_safe_connection_local_sockaddr(c);

        switch (sa->sa_family) {

#if (NGX_HAVE_INET6)
        case AF_INET6:
            sin6 = ngx_safe_sockaddr_in6(sa);

            addr6 = ngx_mail_port_addrs6(port);

            /* the last address is "*" */

            for (i = 0; i < port->naddrs - 1; i++) {
                if (ngx_mail_in6_addr_eq(&addr6[i].addr6, &sin6->sin6_addr)) {
                    break;
                }
            }

            addr_conf = &addr6[i].conf;

            break;
#endif

        default: /* AF_INET */
            sin = ngx_safe_sockaddr_in(sa);

            addr = ngx_mail_port_addrs(port);

            /* the last address is "*" */

            for (i = 0; i < port->naddrs - 1; i++) {
                if (addr[i].addr == sin->sin_addr.s_addr) {
                    break;
                }
            }

            addr_conf = &addr[i].conf;

            break;
        }

    } else {
        switch (ngx_safe_connection_local_sockaddr(c)->sa_family) {

#if (NGX_HAVE_INET6)
        case AF_INET6:
            addr6 = ngx_mail_port_addrs6(port);
            addr_conf = &addr6[0].conf;
            break;
#endif

        default: /* AF_INET */
            addr = ngx_mail_port_addrs(port);
            addr_conf = &addr[0].conf;
            break;
        }
    }

    /* kept: the calls below end the borrow of addr_conf */
    proxy_protocol = addr_conf->proxy_protocol;

    s = ngx_mail_session_alloc(c);
    if (s == NULL) {
        ngx_mail_close_connection(c);
        return;
    }

    s->signature = NGX_MAIL_MODULE;

    s->main_conf = addr_conf->ctx->main_conf;
    s->srv_conf = addr_conf->ctx->srv_conf;

#if (NGX_MAIL_SSL)
    s->ssl = addr_conf->ssl;
#endif

    s->addr_text = &addr_conf->addr_text;

    ngx_mail_session_set_connection(s, c);
    ngx_safe_mail_session_set(c, s);

    s = ngx_mail_session(c);

    ngx_mail_set_connection_log(c);

    s = ngx_mail_session(c);

    len = ngx_sock_ntop(ngx_safe_connection_sockaddr(c), c->socklen, text,
                        NGX_SOCKADDR_STRLEN, 1);

    NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0, "*%uA client %*s connected to %V",
                 NGX_SAFE_UATOMIC(c->number), NGX_SAFE_BYTES(text, len),
                 NGX_SAFE_STR(ngx_mail_session_addr_text(s)));

    ctx = ngx_mail_log_ctx_alloc(c);
    if (ctx == NULL) {
        ngx_mail_close_connection(c);
        return;
    }

    ctx->client = &c->addr_text;
    ctx->session = s;

    c->log->connection = c->number;
    ngx_mail_set_log_handler(c->log);
    ngx_mail_log_ctx_set(c->log, ctx);
    ngx_safe_log_set_action(c->log, "sending client greeting line");

    c->log_error = NGX_ERROR_INFO;

    rev = c->read;
    ngx_mail_set_event_handler(rev, ngx_mail_init_session_handler);

    if (proxy_protocol) {
        ngx_safe_log_set_action(c->log, "reading PROXY protocol");

        ngx_mail_set_event_handler(rev, ngx_mail_proxy_protocol_handler);

        if (!rev->ready) {
            cscf = ngx_mail_core_srv_conf(ngx_mail_session(c));
            ngx_safe_add_timer(rev, cscf->timeout);

            if (ngx_handle_read_event(rev, 0) != NGX_OK) {
                ngx_mail_close_connection(ngx_safe_event_connection(rev));
            }

            return;
        }
    }

    if (ngx_safe_use_accept_mutex()) {
        ngx_safe_post_event(rev);
        return;
    }

    ngx_safe_event_call(rev);
}


static void
ngx_mail_proxy_protocol_handler(ngx_event_t *rev)
{
    u_char                     buf[NGX_PROXY_PROTOCOL_MAX_HEADER];
    ssize_t                    n, size;
    ngx_err_t                  err;
    ngx_connection_t          *c;
    ngx_mail_core_srv_conf_t  *cscf;

    c = ngx_safe_event_connection(rev);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail PROXY protocol handler");

    if (rev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
        c->timedout = 1;
        ngx_mail_close_connection(c);
        return;
    }

    n = recv(c->fd, buf, sizeof(buf), MSG_PEEK);

    err = ngx_socket_errno;

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0, "recv(): %z",
                       NGX_SAFE_SSIZE(n));

    if (n == -1) {
        if (err == NGX_EAGAIN) {
            rev->ready = 0;

            if (!rev->timer_set) {
                cscf = ngx_mail_core_srv_conf(ngx_mail_session(c));
                ngx_safe_add_timer(rev, cscf->timeout);
            }

            if (ngx_handle_read_event(rev, 0) != NGX_OK) {
                ngx_mail_close_connection(ngx_safe_event_connection(rev));
            }

            return;
        }

        ngx_safe_connection_error(c, err, "recv() failed");

        ngx_mail_close_connection(c);
        return;
    }

    size = ngx_mail_proxy_protocol_read(c, buf, n);

    if (size == -1) {
        ngx_mail_close_connection(c);
        return;
    }

    if (ngx_safe_connection_recv(c, buf, size) != size) {
        ngx_mail_close_connection(c);
        return;
    }

    if (ngx_mail_realip_handler(ngx_mail_session(c)) != NGX_OK) {
        ngx_mail_close_connection(c);
        return;
    }

    ngx_mail_init_session_handler(rev);
}


static void
ngx_mail_init_session_handler(ngx_event_t *rev)
{
    ngx_connection_t  *c;

    c = ngx_safe_event_connection(rev);

#if (NGX_MAIL_SSL)
    {
    ngx_mail_session_t   *s;
    ngx_mail_ssl_conf_t  *sslcf;

    s = c->data;

    if (s->ssl) {
        c->log->action = "SSL handshaking";

        sslcf = ngx_mail_get_module_srv_conf(s, ngx_mail_ssl_module);

        ngx_mail_ssl_init_connection(&sslcf->ssl, c);
        return;
    }

    }
#endif

    ngx_mail_init_session(c);
}


#if (NGX_MAIL_SSL)

void
ngx_mail_starttls_handler(ngx_event_t *rev)
{
    ngx_connection_t     *c;
    ngx_mail_session_t   *s;
    ngx_mail_ssl_conf_t  *sslcf;

    c = rev->data;
    s = c->data;
    s->starttls = 1;

    c->log->action = "in starttls state";

    sslcf = ngx_mail_get_module_srv_conf(s, ngx_mail_ssl_module);

    ngx_mail_ssl_init_connection(&sslcf->ssl, c);
}


static void
ngx_mail_ssl_init_connection(ngx_ssl_t *ssl, ngx_connection_t *c)
{
    ngx_mail_session_t        *s;
    ngx_mail_core_srv_conf_t  *cscf;

    if (ngx_ssl_create_connection(ssl, c, 0) != NGX_OK) {
        ngx_mail_close_connection(c);
        return;
    }

    if (ngx_ssl_handshake(c) == NGX_AGAIN) {

        s = c->data;

        if (!c->read->timer_set) {
            cscf = ngx_mail_get_module_srv_conf(s, ngx_mail_core_module);
            ngx_add_timer(c->read, cscf->timeout);
        }

        c->ssl->handler = ngx_mail_ssl_handshake_handler;

        return;
    }

    ngx_mail_ssl_handshake_handler(c);
}


static void
ngx_mail_ssl_handshake_handler(ngx_connection_t *c)
{
    ngx_mail_session_t        *s;
    ngx_mail_core_srv_conf_t  *cscf;

    if (c->ssl->handshaked) {

        s = c->data;

        if (ngx_mail_verify_cert(s, c) != NGX_OK) {
            return;
        }

        if (s->starttls) {
            cscf = ngx_mail_get_module_srv_conf(s, ngx_mail_core_module);

            c->read->handler = cscf->protocol->init_protocol;
            c->write->handler = ngx_mail_send;

            cscf->protocol->init_protocol(c->read);

            return;
        }

        c->read->ready = 0;

        ngx_mail_init_session(c);
        return;
    }

    ngx_mail_close_connection(c);
}


static ngx_int_t
ngx_mail_verify_cert(ngx_mail_session_t *s, ngx_connection_t *c)
{
    long                       rc;
    X509                      *cert;
    ngx_mail_ssl_conf_t       *sslcf;
    ngx_mail_core_srv_conf_t  *cscf;

    sslcf = ngx_mail_get_module_srv_conf(s, ngx_mail_ssl_module);

    if (!sslcf->verify) {
        return NGX_OK;
    }

    rc = SSL_get_verify_result(c->ssl->connection);

    if (rc != X509_V_OK
        && (sslcf->verify != 3 || !ngx_ssl_verify_error_optional(rc)))
    {
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "client SSL certificate verify error: (%l:%s)",
                      rc, X509_verify_cert_error_string(rc));

        ngx_ssl_remove_cached_session(c->ssl->session_ctx,
                                      (SSL_get0_session(c->ssl->connection)));

        cscf = ngx_mail_get_module_srv_conf(s, ngx_mail_core_module);

        s->out = cscf->protocol->cert_error;
        s->quit = 1;

        c->write->handler = ngx_mail_send;

        ngx_mail_send(s->connection->write);
        return NGX_ERROR;
    }

    if (sslcf->verify == 1) {
        cert = SSL_get_peer_certificate(c->ssl->connection);

        if (cert == NULL) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "client sent no required SSL certificate");

            ngx_ssl_remove_cached_session(c->ssl->session_ctx,
                                       (SSL_get0_session(c->ssl->connection)));

            cscf = ngx_mail_get_module_srv_conf(s, ngx_mail_core_module);

            s->out = cscf->protocol->no_cert;
            s->quit = 1;

            c->write->handler = ngx_mail_send;

            ngx_mail_send(s->connection->write);
            return NGX_ERROR;
        }

        X509_free(cert);
    }

    return NGX_OK;
}

#endif


static void
ngx_mail_init_session(ngx_connection_t *c)
{
    ngx_mail_session_t        *s;
    ngx_mail_core_srv_conf_t  *cscf;

    s = ngx_mail_session(c);

    ngx_safe_log_set_action(c->log, "sending client greeting line");

    cscf = ngx_mail_core_srv_conf(s);

    s->protocol = cscf->protocol->type;

    if (ngx_mail_session_alloc_ctx(c) != NGX_OK) {
        ngx_mail_internal_server_error(c);
        return;
    }

    ngx_mail_set_send_handler(c->write);

    ngx_mail_protocol_init_session(c);
}


ngx_int_t
ngx_mail_salt(ngx_mail_session_t *s, ngx_connection_t *c,
    ngx_mail_core_srv_conf_t *cscf)
{
    u_char  *p;
    size_t   size, n;

    size = sizeof(" <18446744073709551616.@>" CRLF) - 1
           + NGX_TIME_T_LEN
           + cscf->server_name.len;

    p = ngx_pnalloc(c->pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    NGX_SAFE_SNPRINTF(&n, p, size, "<%ul.%T@%V>" CRLF,
                      NGX_SAFE_ULONG(ngx_safe_random()),
                      NGX_SAFE_TIME(ngx_safe_timeofday().sec),
                      NGX_SAFE_STR(&cscf->server_name));

    ngx_safe_str_set(&s->salt, p, n);

    return NGX_OK;
}


#if (NGX_MAIL_SSL)

ngx_int_t
ngx_mail_starttls_only(ngx_mail_session_t *s, ngx_connection_t *c)
{
    ngx_mail_ssl_conf_t  *sslcf;

    if (c->ssl) {
        return 0;
    }

    sslcf = ngx_mail_get_module_srv_conf(s, ngx_mail_ssl_module);

    if (sslcf->starttls == NGX_MAIL_STARTTLS_ONLY) {
        return 1;
    }

    return 0;
}

#endif


/*
 * Decodes the base64 of src into a new block of c's pool; dst gets the
 * decoded bytes. Each AUTH method below did this by hand.
 */
static ngx_int_t
ngx_mail_decode_base64(ngx_connection_t *c, ngx_str_t *dst,
    ngx_str_t *src)
{
    u_char  *p;
    size_t   size;

    size = ngx_base64_decoded_length(src->len);

    p = ngx_pnalloc(c->pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_safe_str_set(dst, p, size);

    if (ngx_decode_base64(dst, src) != NGX_OK) {
        return NGX_DECLINED;
    }

    return NGX_OK;
}


ngx_int_t
ngx_mail_auth_plain(ngx_mail_session_t *s, ngx_connection_t *c,
    ngx_uint_t n)
{
    u_char     *p, *pos, *last;
    ngx_int_t   rc;
    ngx_str_t  *arg, plain;

    arg = ngx_safe_str_array_elts(&s->args);

#if (NGX_DEBUG_MAIL_PASSWD)
    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth plain: \"%V\"", NGX_SAFE_STR(&arg[n]));
#endif

    rc = ngx_mail_decode_base64(c, &plain, &arg[n]);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
            "client sent invalid base64 encoding in AUTH PLAIN command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    p = plain.data;
    last = p + plain.len;

    while (p < last && *p++) { /* void */ }

    if (p == last) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                     "client sent invalid login in AUTH PLAIN command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    pos = p;

    while (p < last && *p) { p++; }

    if (p == last) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                     "client sent invalid password in AUTH PLAIN command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    ngx_safe_str_set(&s->login, pos, p - pos);
    p++;

    ngx_safe_str_set(&s->passwd, p, last - p);

#if (NGX_DEBUG_MAIL_PASSWD)
    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth plain: \"%V\" \"%V\"",
                       NGX_SAFE_STR(&s->login), NGX_SAFE_STR(&s->passwd));
#endif

    return NGX_DONE;
}


ngx_int_t
ngx_mail_auth_login_username(ngx_mail_session_t *s, ngx_connection_t *c,
    ngx_uint_t n)
{
    ngx_int_t   rc;
    ngx_str_t  *arg, login;

    arg = ngx_safe_str_array_elts(&s->args);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth login username: \"%V\"",
                       NGX_SAFE_STR(&arg[n]));

    rc = ngx_mail_decode_base64(c, &login, &arg[n]);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
            "client sent invalid base64 encoding in AUTH LOGIN command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    s->login = login;

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth login username: \"%V\"",
                       NGX_SAFE_STR(&s->login));

    return NGX_OK;
}


ngx_int_t
ngx_mail_auth_login_password(ngx_mail_session_t *s, ngx_connection_t *c)
{
    ngx_int_t   rc;
    ngx_str_t  *arg, passwd;

    arg = ngx_safe_str_array_elts(&s->args);

#if (NGX_DEBUG_MAIL_PASSWD)
    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth login password: \"%V\"",
                       NGX_SAFE_STR(&arg[0]));
#endif

    rc = ngx_mail_decode_base64(c, &passwd, &arg[0]);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
            "client sent invalid base64 encoding in AUTH LOGIN command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    s->passwd = passwd;

#if (NGX_DEBUG_MAIL_PASSWD)
    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth login password: \"%V\"",
                       NGX_SAFE_STR(&s->passwd));
#endif

    return NGX_DONE;
}


ngx_int_t
ngx_mail_auth_cram_md5_salt(ngx_mail_session_t *s, ngx_connection_t *c,
    char *__counted_by(len) prefix, size_t len)
{
    u_char     *p, *q;
    ngx_str_t   salt, src;
    ngx_uint_t  n;
    size_t      size;

    size = len + ngx_base64_encoded_length(s->salt.len) + 2;

    p = ngx_pnalloc(c->pool, size);
    if (p == NULL) {
        return NGX_ERROR;
    }

    q = ngx_safe_cpymem(p, prefix, len);

    /* the salt without its CRLF: nginx shortened s->salt by 2 and grew it
       back after; a view leaves s->salt as it is */
    ngx_safe_str_set(&src, s->salt.data, s->salt.len - 2);
    ngx_safe_str_set(&salt, q, size - len);

    ngx_encode_base64(&salt, &src);

    n = len + salt.len;
    p[n++] = CR; p[n++] = LF;

    ngx_safe_str_set(&s->out, p, n);

    return NGX_OK;
}


ngx_int_t
ngx_mail_auth_cram_md5(ngx_mail_session_t *s, ngx_connection_t *c)
{
    u_char     *p, *last;
    ngx_int_t   rc;
    ngx_str_t  *arg, login;

    arg = ngx_safe_str_array_elts(&s->args);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth cram-md5: \"%V\"", NGX_SAFE_STR(&arg[0]));

    rc = ngx_mail_decode_base64(c, &login, &arg[0]);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
            "client sent invalid base64 encoding in AUTH CRAM-MD5 command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    s->login = login;

    p = login.data;
    last = p + login.len;

    while (p < last) {
        if (*p++ == ' ') {
            ngx_safe_str_shrink(&s->login, p - login.data - 1);
            ngx_safe_str_set(&s->passwd, p, last - p);
            break;
        }
    }

    if (s->passwd.len != 32) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
            "client sent invalid CRAM-MD5 hash in AUTH CRAM-MD5 command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth cram-md5: \"%V\" \"%V\"",
                       NGX_SAFE_STR(&s->login), NGX_SAFE_STR(&s->passwd));

    s->auth_method = NGX_MAIL_AUTH_CRAM_MD5;

    return NGX_DONE;
}


ngx_int_t
ngx_mail_auth_external(ngx_mail_session_t *s, ngx_connection_t *c,
    ngx_uint_t n)
{
    ngx_int_t   rc;
    ngx_str_t  *arg, external;

    arg = ngx_safe_str_array_elts(&s->args);

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth external: \"%V\"", NGX_SAFE_STR(&arg[n]));

    rc = ngx_mail_decode_base64(c, &external, &arg[n]);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc != NGX_OK) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
            "client sent invalid base64 encoding in AUTH EXTERNAL command");
        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    s->login = external;

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "mail auth external: \"%V\"", NGX_SAFE_STR(&s->login));

    s->auth_method = NGX_MAIL_AUTH_EXTERNAL;

    return NGX_DONE;
}


void
ngx_mail_send(ngx_event_t *wev)
{
    ssize_t                    n;
    ngx_connection_t          *c;
    ngx_mail_session_t        *s;
    ngx_mail_core_srv_conf_t  *cscf;

    c = ngx_safe_event_connection(wev);
    s = ngx_mail_session(c);

    if (wev->timedout) {
        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, NGX_ETIMEDOUT, "client timed out");
        c->timedout = 1;
        ngx_mail_close_connection(c);
        return;
    }

    if (s->out.len == 0) {
        if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
            ngx_mail_close_connection(c);
        }

        return;
    }

    n = ngx_safe_connection_send(c, s->out.data, s->out.len);

    /* c->send may change c; the session is c's still */
    s = ngx_mail_session(c);

    if (n > 0) {
        ngx_safe_str_set(&s->out, s->out.data + n, s->out.len - n);

        if (s->out.len != 0) {
            goto again;
        }

        if (wev->timer_set) {
            ngx_safe_del_timer(wev);
        }

        c = ngx_safe_event_connection(wev);
        s = ngx_mail_session(c);

        if (s->quit) {
            ngx_mail_close_connection(c);
            return;
        }

        if (s->blocked) {
            ngx_safe_event_call(c->read);
        }

        return;
    }

    if (n == NGX_ERROR) {
        ngx_mail_close_connection(c);
        return;
    }

    /* n == NGX_AGAIN */

again:

    cscf = ngx_mail_core_srv_conf(s);

    ngx_safe_add_timer(c->write, cscf->timeout);

    if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
        ngx_mail_close_connection(c);
        return;
    }
}


/*
 * The protocol modules pass the session and its connection; the session is
 * taken from c here, so the checker sees that a close ends it.
 */
ngx_int_t
ngx_mail_read_command(ngx_mail_session_t *unused, ngx_connection_t *c)
{
    ssize_t                    n;
    ngx_int_t                  rc;
    ngx_str_t                  l;
    ngx_buf_t                 *b;
    ngx_mail_session_t        *s;
    ngx_mail_core_srv_conf_t  *cscf;

    s = ngx_mail_session(c);
    b = s->buffer;

    if (b->last < b->end) {

        n = ngx_safe_connection_recv(c, ngx_mail_buf_free_space(b),
                                     b->end - b->last);

        if (n == NGX_ERROR || n == 0) {
            ngx_mail_close_connection(c);
            return NGX_ERROR;
        }

        s = ngx_mail_session(c);
        b = s->buffer;

        if (n > 0) {
            ngx_safe_buf_set_data(b, b->pos - b->start,
                                  b->last - b->start + n);
        }

        if (n == NGX_AGAIN) {
            if (b->pos == b->last) {
                return NGX_AGAIN;
            }
        }
    }

    rc = ngx_mail_protocol_parse_command(s);

    /* the parser changed s */
    b = s->buffer;
    cscf = ngx_mail_core_srv_conf(s);

    if (rc == NGX_AGAIN) {

        if (b->last < b->end) {
            return rc;
        }

        ngx_safe_str_set(&l, b->start, b->last - b->start);

        NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                     "client sent too long command \"%V\"", NGX_SAFE_STR(&l));

        s->quit = 1;

        return NGX_MAIL_PARSE_INVALID_COMMAND;
    }

    if (rc == NGX_MAIL_PARSE_INVALID_COMMAND) {

        s->errors++;

        if (s->errors >= cscf->max_errors) {
            NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                         "client sent too many invalid commands");
            s->quit = 1;
        }

        return rc;
    }

    if (rc == NGX_IMAP_NEXT) {
        return rc;
    }

    if (rc == NGX_ERROR) {
        ngx_mail_close_connection(c);
        return NGX_ERROR;
    }

    return NGX_OK;
}


/* as ngx_mail_read_command, the session is taken from c */
void
ngx_mail_auth(ngx_mail_session_t *unused, ngx_connection_t *c)
{
    ngx_buf_t           *b;
    ngx_mail_session_t  *s;

    s = ngx_mail_session(c);
    b = s->buffer;

    s->args.nelts = 0;

    if (b->pos == b->last) {
        ngx_safe_buf_set_data(b, 0, 0);
    }

    s->state = 0;

    if (c->read->timer_set) {
        ngx_safe_del_timer(c->read);
    }

    s = ngx_mail_session(c);
    s->login_attempt++;

    ngx_mail_auth_http_init(c);
}


/* the protocol modules' entry point, which has only the session */
void
ngx_mail_session_internal_server_error(ngx_mail_session_t *s)
{
    ngx_mail_internal_server_error(ngx_mail_session_client(s));
}


void
ngx_mail_internal_server_error(ngx_connection_t *c)
{
    ngx_mail_session_t        *s;
    ngx_mail_core_srv_conf_t  *cscf;

    s = ngx_mail_session(c);

    cscf = ngx_mail_core_srv_conf(s);

    s->out = cscf->protocol->internal_server_error;
    s->quit = 1;

    ngx_mail_send_conn(c);
}


void
ngx_mail_close_connection(ngx_connection_t *c)
{
    ngx_pool_t  *_Owned _Nullable pool;

    NGX_SAFE_LOG_DEBUG(NGX_LOG_DEBUG_MAIL, c->log, 0,
                       "close mail connection: %d", NGX_SAFE_CINT(c->fd));

#if (NGX_MAIL_SSL)

    if (c->ssl) {
        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            c->ssl->handler = ngx_mail_close_connection;
            return;
        }
    }

#endif

#if (NGX_STAT_STUB)
    (void) ngx_atomic_fetch_add(ngx_stat_active, -1);
#endif

    c->destroyed = 1;

    /* nginx left c->pool pointing at the destroyed pool; ngx_close_connection
       does not read it, and ngx_get_connection zeroes it on reuse */
    pool = _Take(c->pool);

    ngx_close_connection(c);

    if (pool) {
        ngx_destroy_pool(pool);
    }
}


/* the log context's client address text and session are the connection's,
   which the log belongs to */
static ngx_str_t *
ngx_mail_log_ctx_client(ngx_mail_log_ctx_t *ctx)
{
    __unsafe {
        return ctx->client;
    }
}


static ngx_mail_session_t *_Nullable
ngx_mail_log_ctx_session(ngx_mail_log_ctx_t *ctx)
{
    __unsafe {
        return ctx->session;
    }
}


/* what ngx_mail_log_error writes into the len bytes of buf; its length */
static size_t
ngx_mail_log_error_text(ngx_log_t *log, u_char *__counted_by(len) buf,
    size_t len)
{
    size_t               n, off;
    const char          *__null_terminated _Nullable action;
    ngx_mail_session_t    *s;
    ngx_mail_log_ctx_t    *ctx;
    ngx_mail_proxy_ctx_t  *proxy;

    off = 0;

    action = ngx_safe_log_action(log);

    if (action) {
        NGX_SAFE_SNPRINTF(&n, buf, len, " while %s",
                          NGX_SAFE_CSTR(action));
        off += n;
    }

    ctx = ngx_mail_log_ctx(log);

    NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", client: %V",
                      NGX_SAFE_STR(ngx_mail_log_ctx_client(ctx)));
    off += n;

    s = ngx_mail_log_ctx_session(ctx);

    if (s == NULL) {
        return off;
    }

    NGX_SAFE_SNPRINTF(&n, buf + off, len - off, "%s, server: %V",
                      NGX_SAFE_CSTR(s->starttls ? " using starttls" : ""),
                      NGX_SAFE_STR(ngx_mail_session_addr_text(s)));
    off += n;

    if (s->login.len) {
        NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", login: \"%V\"",
                          NGX_SAFE_STR(&s->login));
        off += n;
    }

    proxy = ngx_mail_session_proxy(s);

    if (proxy == NULL) {
        return off;
    }

    NGX_SAFE_SNPRINTF(&n, buf + off, len - off, ", upstream: %V",
                      NGX_SAFE_STR(proxy->upstream.name));
    off += n;

    return off;
}


/* nginx's log handler type passes buf as a plain pointer to its len bytes,
   and takes back the end of what was written */
__unsafe u_char *
ngx_mail_log_error(ngx_log_t *log, u_char *buf, size_t len)
{
    u_char  *__bidi_indexable p;

    p = __unsafe_forge_bidi_indexable(u_char *, buf, len);

    return __unsafe_forge_single(u_char *,
                                 p + ngx_mail_log_error_text(log, p, len));
}
