/*
 * Typed access to a mail session, for the mail files built with -fsafe-c.
 *
 * Who frees the session: it is a block of the client connection's pool, and
 * ngx_mail_close_connection destroys that pool. So the checker is shown the
 * session as a borrow of the client connection: ngx_mail_session(c) takes a
 * const connection, and its result lives until the next call that is passed
 * the connection non-const (ngx_mail_close_connection, ngx_mail_send_conn,
 * ngx_mail_internal_server_error, ngx_mail_read_command, ...). Using the
 * session after such a call is an error; get it again from the connection.
 *
 * A function that only reads or fills the session takes it with a const
 * connection; one that may close the connection takes the connection and gets
 * the session itself. The session's back pointer to its connection gives only
 * a const view, so a function holding just the session cannot close it.
 *
 * An auth_http or upstream peer connection has the session as its data too
 * and shares the client's pool (ngx_close_connection never frees c->pool),
 * so its handlers find the client first and borrow the session from it.
 */

#ifndef _NGX_MAIL_SAFE_H_INCLUDED_
#define _NGX_MAIL_SAFE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_mail.h>
#include "ngx_safe_types.h"
#include "ngx_safe_log.h"


#ifndef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnullability-completeness"
#endif

NGX_SAFE_BEGIN


NGX_MAIL_CONF_OF(ngx_mail_core_srv_conf, ngx_mail_core_srv_conf_t,
                 ngx_mail_core, srv)


/* c->data of a mail client connection (and of its peers) is its session */
__unsafe NGX_SAFE_FN ngx_mail_session_t *
ngx_mail_session(const ngx_connection_t *c)
{
    return c->data;
}


/* s->connection, the back pointer, as a const view: it may not be closed */
NGX_SAFE_FN const ngx_connection_t *
ngx_mail_session_connection(const ngx_mail_session_t *s)
{
    __unsafe {
        return s->connection;
    }
}


/* the listen address text, the configuration's */
NGX_SAFE_FN ngx_str_t *
ngx_mail_session_addr_text(const ngx_mail_session_t *s)
{
    __unsafe {
        return s->addr_text;
    }
}


/* the proxy state, null until ngx_mail_proxy_init makes it */
NGX_SAFE_FN ngx_mail_proxy_ctx_t *_Nullable
ngx_mail_session_proxy(const ngx_mail_session_t *s)
{
    __unsafe {
        return s->proxy;
    }
}


/* the client's log, the session's connection's */
NGX_SAFE_FN ngx_log_t *
ngx_mail_session_log(const ngx_mail_session_t *s)
{
    __unsafe {
        return ngx_mail_session_connection(s)->log;
    }
}


/*
 * The client connection of an auth_http or upstream peer: the peer's data is
 * the session, whose connection is the client. The client is a different
 * connection from peer, so closing peer leaves it and its session alone.
 */
__unsafe NGX_SAFE_FN ngx_connection_t *
ngx_mail_peer_client(const ngx_connection_t *peer)
{
    return ((ngx_mail_session_t *) peer->data)->connection;
}


/*
 * The client connection of a session, writable: only for
 * ngx_mail_session_internal_server_error, the session-only entry point the
 * protocol modules (not checked) call; checked code calls the connection one.
 */
NGX_SAFE_FN ngx_connection_t *
ngx_mail_session_client(ngx_mail_session_t *s)
{
    __unsafe {
        return s->connection;
    }
}


/* a new session's back pointer, set once by ngx_mail_init_connection */
NGX_SAFE_FN void
ngx_mail_session_set_connection(ngx_mail_session_t *s, ngx_connection_t *c)
{
    s->connection = c;
}


/*
 * A peer (auth_http, upstream) gets the client's session as its data and
 * allocates from the client's pool; ngx_close_connection(peer) never frees
 * peer->pool, so only the client's close destroys it.
 */
__unsafe NGX_SAFE_FN void
ngx_mail_peer_attach(ngx_connection_t *peer, const ngx_connection_t *client)
{
    peer->data = client->data;
    peer->pool = client->pool;
}


/*
 * ev->handler = h, for a handler of this program: its checked declaration
 * reads its event as one element, which nginx's typedef does not say
 */
__unsafe NGX_SAFE_FN void
ngx_mail_set_event_handler(ngx_event_t *ev, void (*h)(ngx_event_t *ev))
{
    ev->handler = (ngx_event_handler_pt) h;
}


/* ngx_str_null: no bytes, at null */
NGX_SAFE_FN void
ngx_mail_str_null(ngx_str_t *s)
{
    __unsafe {
        s->len = 0;
        s->data = NULL;
    }
}


/* sends s->out; may close c (on an error, a timeout, or s->quit) */
NGX_SAFE_FN void
ngx_mail_send_conn(ngx_connection_t *c)
{
    ngx_mail_send(c->write);
}


NGX_SAFE_END

#ifndef __SAFE_C__
#pragma clang diagnostic pop
#endif

#endif /* _NGX_MAIL_SAFE_H_INCLUDED_ */
