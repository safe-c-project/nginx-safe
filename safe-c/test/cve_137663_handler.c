/*
 * CVE-2026-137663, reduced to the connection's read handler: the event runs
 * the active request's read handler (which may drop the main request's last
 * reference and free it, with every subrequest in its pool), then finds the
 * request again for the posted requests. Built with -fsafe-c by
 * cve-137663.sh, once as the port writes it (compiles) and once per way of
 * getting it wrong (each must be refused):
 *
 *   CVE_RAW_DATA        1.31.8: r = c->data, read as is
 *   CVE_RAW_SINGLE      the same into a single (non-indexable) pointer
 *   CVE_NO_CHECK        the handle's lookup used without testing for null
 *   CVE_STALE_REQUEST   the request found before the handler used after it
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_http.h>
#include "ngx_http_safe.h"


void cve_137663_read_handler(ngx_event_t *ev);


void
cve_137663_read_handler(ngx_event_t *ev)
{
    ngx_connection_t    *c;
#if defined(CVE_RAW_SINGLE)
#define CVE_RAW_DATA
    ngx_http_request_t  *__single r;
#elif defined(CVE_RAW_DATA)
    ngx_http_request_t  *r;
#else
    ngx_http_request_t  *_Nullable r;
#endif

    c = ngx_safe_event_connection(ev);

#if defined(CVE_RAW_DATA)
    r = c->data;
#else
    r = ngx_http_conn_request(c);
#endif

#if !defined(CVE_NO_CHECK)
    if (r == NULL) {
        return;
    }
#endif

    ngx_safe_http_read_event(r);

    ngx_http_run_posted_requests(c);

#if defined(CVE_STALE_REQUEST)
    r->main->posted_requests = NULL;
#else
    r = ngx_http_conn_request(c);

    if (r == NULL) {
        /* the handler freed the request: nothing of it is left */
        return;
    }

    r->main->posted_requests = NULL;
#endif
}
