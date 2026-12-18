/*
 * CVE-2026-113425's sequence through the port's real API, linked with a
 * build's objects (cve-113425.sh): a client connection with its session and
 * log in its pool, an auth_http peer attached to it, the client closed by
 * ngx_mail_close_connection, then what the peer's read handler does next.
 * Entry point cve_113425_main. CVE_MODE=nginx attaches the peer as 1.31.8
 * did (peer->data = s) and reads the session back after the close, which an
 * ASan build reports as a use after free.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_mail.h>
#include "ngx_mail_safe.h"


static ngx_cycle_t       cycle;
static ngx_log_t         cycle_log;
static ngx_event_t       crev, cwev, prev, pwev;
static ngx_connection_t  client, peer;
static int               failed;


#define EXPECT(cond, what)                                                    \
    do {                                                                      \
        printf("%-4s %s\n", (cond) ? "ok" : "FAIL", what);                    \
        if (!(cond)) { failed++; }                                            \
    } while (0)


int
cve_113425_main(void)
{
    int                  sv[2], fd;
    const char          *mode;
    ngx_pool_t          *request_pool;
    ngx_connection_t    *c;
    ngx_mail_session_t  *s;

    mode = getenv("CVE_MODE");
    if (mode == NULL) {
        mode = "port";
    }

    ngx_pagesize = getpagesize();

    /* log_level 0: nothing is written */
    cycle.log = &cycle_log;
    ngx_cycle = &cycle;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return 2;
    }

    /* the client, as ngx_event_accept and ngx_mail_init_connection leave
       it: its log and its session are blocks of its pool */
    client.fd = sv[0];
    client.number = 7;
    client.read = &crev;
    client.write = &cwev;
    crev.data = &client;
    cwev.data = &client;
    client.pool = ngx_create_pool(1024, &cycle_log);
    client.log = ngx_pcalloc(client.pool, sizeof(ngx_log_t));
    *client.log = cycle_log;
    s = ngx_pcalloc(client.pool, sizeof(ngx_mail_session_t));
    s->connection = &client;
    client.data = s;

    /* the auth_http connection logs to the client's log (peer_init) */
    peer.fd = sv[1];
    peer.number = 8;
    peer.read = &prev;
    peer.write = &pwev;
    prev.data = &peer;
    pwev.data = &peer;
    peer.log = client.log;
    prev.log = client.log;
    pwev.log = client.log;

    request_pool = ngx_create_pool(1024, &cycle_log);

    if (ngx_strcmp(mode, "nginx") == 0) {
        peer.data = s;
        peer.pool = client.pool;

        ngx_mail_close_connection(&client);

        /* ngx_mail_auth_http_read_handler: s = c->data, then ctx from s */
        s = peer.data;
        printf("nginx: the peer read s->quit = %d from the closed client\n",
               (int) s->quit);
        return 1;
    }

    ngx_mail_peer_attach(&peer, &client, request_pool);

    EXPECT(ngx_mail_peer_client(&peer) == &client,
           "client open: the handle finds it");
    EXPECT(ngx_mail_session(ngx_mail_peer_client(&peer)) == s,
           "client open: its session is reached through it");

    ngx_mail_close_connection(&client);

    EXPECT(client.fd == -1 && client.destroyed,
           "ngx_mail_close_connection closed the client");
    EXPECT(ngx_mail_peer_client(&peer) == NULL,
           "client closed: the handle finds nothing");

    /* the slot reused by the next accept: zeroed, numbered anew, open */
    fd = dup(sv[1]);
    ngx_memzero(&client, sizeof(ngx_connection_t));
    client.fd = fd;
    client.number = 9;
    EXPECT(ngx_mail_peer_client(&peer) == NULL,
           "slot reused by another connection: the handle finds nothing");

    /* what a peer handler does when the lookup is null */
    c = ngx_mail_peer_client(&peer);
    if (c == NULL) {
        ngx_mail_peer_close_orphan(&peer);
    }

    EXPECT(peer.fd == -1 && peer.pool == NULL,
           "the orphaned peer is closed and its request pool destroyed");
    EXPECT(peer.log == &cycle_log,
           "the orphan logs to the cycle's log, not the freed client's");

    close(fd);

    printf("%s\n", failed ? "FAILED" : "passed");

    return failed ? 1 : 0;
}
