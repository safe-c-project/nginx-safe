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
 * A function that may close the connection takes the connection and gets
 * the session itself. The session's back pointer to its connection gives only
 * a const view, so a function holding just the session cannot close it.
 * Allocating from the client's pool keeps every block of it, so the
 * allocators here take the connection const and end no borrow of it.
 *
 * An auth_http or upstream peer connection reaches its client through a
 * handle (ngx_mail_peer_attach), not the session: the client may close first
 * (CVE-2026-113425), and then the handle finds nothing and the peer closes
 * itself (ngx_mail_peer_close_orphan). Its handlers find the client first and
 * borrow the session from it.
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
 * The client of an auth_http or upstream peer, through a handle: nginx set
 * peer->data to the session, a block of the client's pool, so a peer handler
 * that ran after the client closed used freed memory (CVE-2026-113425). The
 * handle is the client's connection, which is in cycle->connections and never
 * freed, plus the number the client had when the peer was attached, kept in
 * peer->requests (http's per-connection request count; a mail peer has no
 * requests). ngx_mail_close_connection sets destroyed, ngx_close_connection
 * sets fd to -1, and a reused connection is zeroed and numbered anew, so for
 * a closed client the handle finds nothing.
 *
 * pool is what the peer holds for ngx_mail_peer_close_orphan to destroy:
 * auth_http's request pool (its owner, the session's slot, is freed with the
 * client), null for an upstream (nginx lent it the client's pool, which
 * nothing of the peer's uses). Until the client closes the copy is never
 * followed. __unsafe: data is void *, and pool is a second owner. peer and
 * pool come _Unchecked: the checker sees them as the client's (fields of its
 * session's request or proxy state) and would refuse them next to client.
 */
__unsafe NGX_SAFE_FN void
ngx_mail_peer_attach(ngx_connection_t *_Unchecked peer,
    const ngx_connection_t *client, ngx_pool_t *_Unchecked _Nullable pool)
{
    peer->data = (ngx_connection_t *) client;
    peer->requests = client->number;
    peer->pool = pool;
}


/* the connection a peer's handle names; its memory is never freed, so its
   fields can be read whether or not it is still the client */
__unsafe NGX_SAFE_FN ngx_connection_t *
ngx_mail_peer_slot(const ngx_connection_t *peer)
{
    return peer->data;
}


/* the peer's client, or null once the client is closed: then the peer is
   all that is left of the session (ngx_mail_peer_close_orphan) */
NGX_SAFE_FN ngx_connection_t *_Nullable
ngx_mail_peer_client(const ngx_connection_t *peer)
{
    ngx_connection_t  *c;

    c = ngx_mail_peer_slot(peer);

    if (c->destroyed || c->fd == (ngx_socket_t) -1
        || c->number != peer->requests)
    {
        return NULL;
    }

    return c;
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
ngx_mail_session_set_connection(ngx_mail_session_t *s,
    ngx_connection_t *_Unchecked c)
{
    s->connection = c;
}


/* the peer's log was the client's, a block of the client's pool: an orphan
   logs to the cycle's (__unsafe: ngx_cycle is a global; a worker has one
   thread) */
__unsafe NGX_SAFE_FN void
ngx_mail_peer_orphan_log(ngx_connection_t *peer)
{
    peer->log = ngx_cycle->log;
    peer->read->log = ngx_cycle->log;
    peer->write->log = ngx_cycle->log;
}


/*
 * Closes a peer whose client is gone, and destroys the pool it holds: an
 * auth_http peer holds its request's pool (whose owner, the session, is
 * freed), an upstream none.
 */
NGX_SAFE_FN void
ngx_mail_peer_close_orphan(ngx_connection_t *peer)
{
    ngx_pool_t  *_Owned _Nullable pool;

    ngx_mail_peer_orphan_log(peer);

    NGX_SAFE_LOG(NGX_LOG_INFO, peer->log, 0,
                 "mail client closed, closing its peer connection");

    pool = _Take(peer->pool);

    ngx_close_connection(peer);

    if (pool) {
        ngx_destroy_pool(pool);
    }
}


/*
 * ev->handler = h, for a handler of this program: its checked declaration
 * reads its event as one element, which nginx's typedef does not say. ev is
 * const in the ownership sense: the handler is a function, so the store
 * frees and allocates nothing and ends no borrow of the event's connection.
 */
__unsafe NGX_SAFE_FN void
ngx_mail_set_event_handler(const ngx_event_t *ev, void (*h)(ngx_event_t *ev))
{
    ((ngx_event_t *) ev)->handler = (ngx_event_handler_pt) h;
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


/*
 * size bytes of the client's pool, for the session's strings. c is const: an
 * allocation keeps every block of the pool, so it ends no borrow of c (the
 * session is such a block, which no type can say: it holds pointers that are
 * not the pool's). __unsafe for that claim.
 */
__unsafe NGX_SAFE_FN u_char *__sized_by_or_null(size)
ngx_mail_pnalloc(const ngx_connection_t *c, size_t size)
{
    return __unsafe_forge_bidi_indexable(u_char *, ngx_pnalloc(c->pool, size),
                                         size);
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
