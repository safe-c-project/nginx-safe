/*
 * CVE-2026-113425, reduced to the peer handler: the auth_http connection's
 * read handler runs after ngx_mail_close_connection destroyed the client's
 * pool, with the session in it. Built with -fsafe-c by cve-113425.sh, once
 * as the port writes it (compiles) and once per way of getting it wrong
 * (each must be refused):
 *
 *   CVE_BACK_POINTER     1.31.8: peer->data is the session, read back as is
 *   CVE_NO_CHECK         the handle's lookup used without testing for null
 *   CVE_USE_AFTER_CLOSE  the session used after its client's close
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_mail.h>
#include "ngx_mail_safe.h"


void cve_113425_peer_read_handler(ngx_event_t *rev);


void
cve_113425_peer_read_handler(ngx_event_t *rev)
{
    ngx_connection_t    *peer;
    ngx_mail_session_t  *s;
#if !defined(CVE_BACK_POINTER)
    ngx_connection_t    *_Nullable c;
#endif

    peer = ngx_safe_event_connection(rev);

#if defined(CVE_BACK_POINTER)

    s = peer->data;
    s->quit = 1;

#else

    c = ngx_mail_peer_client(peer);

#if !defined(CVE_NO_CHECK)
    if (c == NULL) {
        ngx_mail_peer_close_orphan(peer);
        return;
    }
#endif

    s = ngx_mail_session(c);
    s->quit = 1;

    ngx_mail_close_connection(c);

#if defined(CVE_USE_AFTER_CLOSE)
    s->quit = 1;
#endif

#endif
}
