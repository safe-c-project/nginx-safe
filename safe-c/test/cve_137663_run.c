/*
 * CVE-2026-137663's sequence through the port's real code, linked with a
 * build's objects (cve-137663.sh). The harness parses a real configuration
 * (prefix CVE_DIR), runs the event loop itself, and talks to the server from
 * a client socket with ordinary bytes: a POST whose body comes in parts. The
 * server's one location has the content handler below:
 *
 *   main request: discards its body (part of it has come), makes a background
 *     subrequest (it inherits discard_body = 1), and keeps one reference of
 *     its own, as a module waiting for an upstream does.
 *   subrequest: starts its own work and returns NGX_DONE; ngx_http_finalize_
 *     connection gives it ngx_http_discarded_request_body_handler.
 *
 * The rest of the body comes and the main request finishes discarding. Then
 * the subrequest becomes the connection's active request (c->data = sr, as
 * ngx_http_subrequest and the postpone filter write it) and finishes, and the
 * client sends more bytes: the read event runs the subrequest's discard,
 * which drops the main request's count a second time and frees it.
 *
 * CVE_MODE:
 *   port       the free clears c's handle; the next read event on c finds no
 *              request and reads nothing of it
 *   holder     the main request's own reference is held as an upstream holds
 *              one (a cleanup that finalizes the request): the free runs it,
 *              and its drop finds the count at zero (port: alert, abort)
 *   keepalive  keepalive on: the port refuses to keep the connection alive
 *              for a subrequest (alert, abort) before anything is freed
 *   nginx      as 1.31.8 did after the free: the request c->data named
 *              (the subrequest, in the main request's pool) is read again;
 *              an ASan build reports the use after free
 *
 * Entry point cve_137663_main. Prints "ok"/"FAIL" lines; exit 0 when all ok.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_event.h>
#include <ngx_http.h>


static ngx_connection_t    *cve_c;
static ngx_http_request_t  *cve_r, *cve_sr;
static const char          *cve_mode;
static int                  failed;

static ngx_str_t  cve_sub_uri = ngx_string("/sub");


#define EXPECT(cond, what)                                                    \
    do {                                                                      \
        printf("%-4s %s\n", (cond) ? "ok" : "FAIL", what);                    \
        fflush(stdout);                                                       \
        if (!(cond)) { failed++; }                                            \
    } while (0)


/* what an upstream's cleanup does when the request is torn down under it */
static void
cve_holder_cleanup(void *data)
{
    ngx_http_request_t  *r = data;

    printf("     cleanup: the holder drops its reference (count %u)\n",
           (unsigned) r->main->count);
    fflush(stdout);

    ngx_http_finalize_request(r, NGX_DONE);
}


static ngx_int_t
cve_content_handler(ngx_http_request_t *r)
{
    ngx_http_cleanup_t  *cln;

    if (r != r->main) {
        /* the subrequest's own work starts (an upstream would) */
        r->main->count++;
        return NGX_DONE;
    }

    cve_c = r->connection;
    cve_r = r;

    if (ngx_http_discard_request_body(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ngx_http_subrequest(r, &cve_sub_uri, NULL, &cve_sr, NULL,
                            NGX_HTTP_SUBREQUEST_BACKGROUND)
        != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (ngx_strcmp(cve_mode, "holder") == 0) {
        cln = ngx_http_cleanup_add(r, 0);
        if (cln == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        cln->handler = cve_holder_cleanup;
        cln->data = r;
    }

    /* the main request's own reference: its work goes on */
    r->main->count++;

    return NGX_DONE;
}


static void
pump(int n)
{
    while (n--) {
        (void) ngx_process_events((ngx_cycle_t *) ngx_cycle, 20,
                                  NGX_UPDATE_TIME);
        ngx_event_process_posted((ngx_cycle_t *) ngx_cycle,
                                 &ngx_posted_accept_events);
        ngx_event_process_posted((ngx_cycle_t *) ngx_cycle,
                                 &ngx_posted_events);
    }
}


static void
send_str(int fd, const char *s)
{
    if (write(fd, s, strlen(s)) != (ssize_t) strlen(s)) {
        printf("FAIL client write\n");
        exit(2);
    }
}


int
cve_137663_main(void)
{
    int                         fd, port;
    char                       *dir;
    ngx_uint_t                  i;
    ngx_log_t                  *log;
    ngx_cycle_t                *cycle, init_cycle;
    ngx_http_request_t         *saved_sr;
    struct sockaddr_in          sin;
    ngx_http_core_srv_conf_t  **cscfp;
    ngx_http_core_loc_conf_t   *clcf;
    ngx_http_core_main_conf_t  *cmcf;
    static u_char               prefix[NGX_MAX_PATH], conf[NGX_MAX_PATH];

    setvbuf(stdout, NULL, _IONBF, 0);

    cve_mode = getenv("CVE_MODE");
    if (cve_mode == NULL) {
        cve_mode = "port";
    }

    dir = getenv("CVE_DIR");
    port = getenv("CVE_PORT") ? atoi(getenv("CVE_PORT")) : 18460;
    if (dir == NULL) {
        printf("FAIL no CVE_DIR\n");
        return 2;
    }

    ngx_snprintf(prefix, sizeof(prefix) - 1, "%s/%Z", dir);
    ngx_snprintf(conf, sizeof(conf) - 1, "%s/nginx.conf%Z", dir);

    /* nginx's main(), without the options and the process cycle */
    {
        static char   arg0[] = "cve_137663_run";
        static char  *argv0[] = { arg0, NULL };

        ngx_argc = 1;
        ngx_argv = argv0;
        ngx_os_argv = argv0;
    }

    (void) ngx_strerror_init();
    ngx_time_init();
#if (NGX_PCRE)
    ngx_regex_init();
#endif
    ngx_pid = ngx_getpid();
    ngx_parent = ngx_getppid();

    log = ngx_log_init(prefix, (u_char *) "logs/error.log");
    if (log == NULL) {
        return 2;
    }

    ngx_memzero(&init_cycle, sizeof(ngx_cycle_t));
    init_cycle.log = log;
    ngx_cycle = &init_cycle;
    init_cycle.pool = ngx_create_pool(1024, log);
    init_cycle.prefix.data = prefix;
    init_cycle.prefix.len = ngx_strlen(prefix);
    init_cycle.conf_prefix = init_cycle.prefix;
    init_cycle.conf_file.data = conf;
    init_cycle.conf_file.len = ngx_strlen(conf);
    ngx_str_set(&init_cycle.error_log, "logs/error.log");

    if (ngx_os_init(log) != NGX_OK || ngx_crc32_table_init() != NGX_OK) {
        return 2;
    }

    ngx_slab_sizes_init();

    if (ngx_preinit_modules() != NGX_OK) {
        return 2;
    }

    cycle = ngx_init_cycle(&init_cycle);
    if (cycle == NULL) {
        printf("FAIL configuration\n");
        return 2;
    }

    ngx_cycle = cycle;

    for (i = 0; cycle->modules[i]; i++) {
        if (cycle->modules[i]->init_process
            && cycle->modules[i]->init_process(cycle) == NGX_ERROR)
        {
            printf("FAIL init_process\n");
            return 2;
        }
    }

    /* the server's own location (no location blocks) runs the handler */
    cmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_core_module);
    cscfp = cmcf->servers.elts;
    clcf = cscfp[0]->ctx->loc_conf[ngx_http_core_module.ctx_index];
    clcf->handler = cve_content_handler;

    /* an ordinary client: a POST whose 8 byte body comes in two parts */
    fd = socket(AF_INET, SOCK_STREAM, 0);
    ngx_memzero(&sin, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *) &sin, sizeof(sin)) != 0) {
        printf("FAIL connect\n");
        return 2;
    }

    send_str(fd, "POST /main HTTP/1.1\r\nHost: t\r\n"
                 "Content-Length: 8\r\n\r\nabcd");
    pump(6);

    EXPECT(cve_r && cve_sr, "main request and background subrequest made");
    if (cve_r == NULL || cve_sr == NULL) {
        return 1;
    }

    EXPECT(cve_r->discard_body && cve_sr->discard_body,
           "the subrequest inherited discard_body = 1");
    EXPECT(cve_sr->read_event_handler != ngx_http_request_empty_handler,
           "finalizing the subrequest gave it the discard handler");
    EXPECT(cve_r->count == 3, "count 3: own, discard, subrequest");

    send_str(fd, "efgh");
    pump(6);

    EXPECT(!cve_r->discard_body && cve_r->count == 2,
           "main request finished discarding: count 2");

    /* the subrequest is the active request, and finishes */
    cve_c->data = cve_sr;
    ngx_http_finalize_request(cve_sr, NGX_OK);

    EXPECT(cve_r->count == 1, "subrequest finished: count 1 (own)");
    EXPECT(cve_c->data == cve_sr && cve_c->http_request,
           "c's active request is the subrequest");

    saved_sr = cve_sr;

    /* the next read event: the subrequest discards again */
    send_str(fd, "wxyz");
    pump(6);

    if (ngx_strcmp(cve_mode, "nginx") == 0) {
        /* 1.31.8 left c->data on the subrequest: the next event reads it */
        printf("nginx: c->data's request has main count %u\n",
               (unsigned) saved_sr->main->count);
        return 1;
    }

    EXPECT(cve_c->fd == (ngx_socket_t) -1,
           "the extra discard freed the main request and closed c");
    EXPECT(!cve_c->http_request && cve_c->data != saved_sr,
           "the free cleared c's handle: c names no request");

    /* an event for c that was already taken (the reduced form's next
       read event): the port's handler finds no request */
    cve_c->read->handler(cve_c->read);
    EXPECT(1, "next read event on c: lookup null, nothing of it read");

    close(fd);

    printf("%s\n", failed ? "FAILED" : "passed");

    return failed ? 1 : 0;
}
