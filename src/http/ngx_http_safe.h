/*
 * c->data of an HTTP connection, for the http files built with -fsafe-c.
 *
 * c->data is the http connection (a block of c->pool) between requests and
 * the active request during one. Which of the two it is, and whether the
 * request is still alive, is kept in the connection itself (c->http_request),
 * a slot of cycle->connections that is never freed, so finding the request
 * reads nothing of the request's memory before it is known to be alive.
 *
 * The free of a main request (ngx_http_free_request) puts the http connection
 * back into c->data before the request's pool is destroyed. A subrequest is a
 * block of that same pool, so after the free nothing of the request reaches c
 * any more: ngx_http_conn_request(c) is null, and every caller tests it.
 * 1.31.8 kept c->data on the freed request (CVE-2026-137663: a subrequest
 * that inherited discard_body dropped the main request's count a second
 * time, and the next event on c read the freed request).
 *
 * The main request's reference count drops only through ngx_http_main_unref,
 * which stops (alert, abort) instead of going below zero.
 */

#ifndef _NGX_HTTP_SAFE_H_INCLUDED_
#define _NGX_HTTP_SAFE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_safe_types.h"
#include "ngx_safe_log.h"


#ifndef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnullability-completeness"
#endif

NGX_SAFE_BEGIN


/* c->data typed as the request; only ngx_http_conn_request calls it, once
   c->http_request says it is a live request (__unsafe: c->data is void *) */
__unsafe NGX_SAFE_FN ngx_http_request_t *
ngx_http_conn_data_request(const ngx_connection_t *c)
{
    return __unsafe_forge_single(ngx_http_request_t *, c->data);
}


/* c->data typed as the http connection; only ngx_http_conn_hc calls it */
__unsafe NGX_SAFE_FN ngx_http_connection_t *_Nullable
ngx_http_conn_data_hc(const ngx_connection_t *c)
{
    return __unsafe_forge_single(ngx_http_connection_t *, c->data);
}


/*
 * The active request of c, or null when c has none: between requests, after
 * the request was freed, or once c is closed. The result is a borrow of c:
 * the next call passed c ends it.
 */
NGX_SAFE_FN ngx_http_request_t *_Nullable
ngx_http_conn_request(const ngx_connection_t *c)
{
    ngx_http_request_t  *r;

    if (!c->http_request || c->fd == (ngx_socket_t) -1) {
        return NULL;
    }

    r = ngx_http_conn_data_request(c);

    /* alive, so this reads a request: a wrong type was stored by code
       outside the port */
    if (r->signature != NGX_HTTP_MODULE) {
        ngx_abort();
    }

    return r;
}


/* c->data as the http connection, between requests; aborts when c holds a
   request or is closed (its pool, with the http connection, is gone) */
NGX_SAFE_FN ngx_http_connection_t *
ngx_http_conn_hc(const ngx_connection_t *c)
{
    ngx_http_connection_t  *_Nullable hc;

    if (c->http_request || c->fd == (ngx_socket_t) -1) {
        ngx_abort();
    }

    hc = ngx_http_conn_data_hc(c);

    if (hc == NULL) {
        ngx_abort();
    }

    return hc;
}


/* the main request of c's active request (all requests of an HTTP/1
   connection share one), or null when there is none */
NGX_SAFE_FN ngx_http_request_t *_Nullable
ngx_http_conn_main(const ngx_connection_t *c)
{
    ngx_http_request_t  *_Nullable r;

    r = ngx_http_conn_request(c);

    if (r == NULL) {
        return NULL;
    }

    return r->main;
}


/*
 * c->data = r (a request of c) or hc (c's http connection). c is const in the
 * ownership sense: the store frees and allocates nothing, what c->data
 * pointed to stays where it is.
 */
__unsafe NGX_SAFE_FN void
ngx_http_conn_set_request(const ngx_connection_t *c,
    ngx_http_request_t *_Unchecked r)
{
    ((ngx_connection_t *) c)->data = r;
    ((ngx_connection_t *) c)->http_request = 1;
}


__unsafe NGX_SAFE_FN void
ngx_http_conn_set_hc(const ngx_connection_t *c,
    ngx_http_connection_t *_Unchecked hc)
{
    ((ngx_connection_t *) c)->data = hc;
    ((ngx_connection_t *) c)->http_request = 0;
}


/* whether r is the active request of c (only compared) */
__unsafe NGX_SAFE_FN ngx_uint_t
ngx_http_conn_is(const ngx_connection_t *c, const ngx_http_request_t *r)
{
    return c->http_request && c->data == r;
}


/*
 * Drops one reference of the main request mr and returns what is left. A
 * drop below zero means a reference was dropped twice, and the owner of the
 * last one may already have freed the request: stop here. nginx logs the
 * alert and carries on.
 */
NGX_SAFE_FN ngx_uint_t
ngx_http_main_unref(ngx_http_request_t *mr)
{
    if (mr->count == 0) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, mr->connection->log, 0,
                      "http request count is zero");
        ngx_abort();
    }

    mr->count--;

    return mr->count;
}


/*
 * Takes one more reference of the main request mr. count is a 16-bit field:
 * one past 65535 wraps to zero, and the next drop would free a request that
 * still has holders. nginx's own subrequest limit stops well before it
 * (ngx_http_subrequest refuses above 65535 - 1000); a reference taken
 * elsewhere is not limited, so stop here too.
 */
NGX_SAFE_FN void
ngx_http_main_ref(ngx_http_request_t *mr)
{
    if (mr->count >= 65535) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, mr->connection->log, 0,
                      "http request count is too large");
        ngx_abort();
    }

    mr->count++;
}


NGX_SAFE_END

#ifndef __SAFE_C__
#pragma clang diagnostic pop
#endif

#endif /* _NGX_HTTP_SAFE_H_INCLUDED_ */
