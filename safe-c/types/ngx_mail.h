/* Types file for what ngx_mail_auth_http_module.c uses of nginx's mail headers (core ones:
   ngx_core.h). nginx's headers stay unchanged; this restates the session struct the module
   reads and writes, and the mail functions it calls, with what nginx's code keeps but does
   not write down. */
/* nginx's own mail headers include <ngx_mail.h> again while it is being read; those
   nested includes pass straight through, and only the outermost one restates. */
#ifdef NGX_MAIL_SAFE_C_TYPES
#include_next <ngx_mail.h>
#else
#define NGX_MAIL_SAFE_C_TYPES
#include_next <ngx_mail.h>
#pragma clang safe_c types

/* from ngx_mail.h, unchanged: the session is a block of its connection's pool, and the
   strings are blocks of that pool or of the client's buffer */
typedef struct {
    uint32_t                signature;         /* "MAIL" */

    ngx_connection_t       *connection;

    ngx_str_t               out;
    ngx_buf_t              *buffer;

    void                  **ctx;
    void                  **main_conf;
    void                  **srv_conf;

    ngx_resolver_ctx_t     *resolver_ctx;

    ngx_mail_proxy_ctx_t   *proxy;

    ngx_uint_t              mail_state;

    unsigned                ssl:1;
    unsigned                protocol:3;
    unsigned                blocked:1;
    unsigned                quit:1;
    unsigned                quoted:1;
    unsigned                backslash:1;
    unsigned                no_sync_literal:1;
    unsigned                starttls:1;
    unsigned                esmtp:1;
    unsigned                auth_method:3;
    unsigned                auth_wait:1;

    ngx_str_t               login;
    ngx_str_t               passwd;

    ngx_str_t               salt;
    ngx_str_t               tag;
    ngx_str_t               tagged_line;
    ngx_str_t               text;

    ngx_str_t              *addr_text;
    ngx_str_t               host;
    ngx_str_t               smtp_helo;
    ngx_str_t               smtp_from;
    ngx_str_t               smtp_to;

    ngx_str_t               cmd;

    ngx_uint_t              command;
    ngx_array_t             args;

    ngx_uint_t              errors;
    ngx_uint_t              login_attempt;

    /* used to parse POP3/IMAP/SMTP command */

    ngx_uint_t              state;
    u_char                 *tag_start;
    u_char                 *cmd_start;
    u_char                 *arg_start;
    ngx_uint_t              literal_len;
} ngx_mail_session_t;

/* as nginx declares them: they free nothing and keep no pointer they are passed */
ngx_int_t ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags);
ngx_int_t ngx_handle_write_event(ngx_event_t *wev, size_t lowat);
ngx_int_t ngx_event_connect_peer(ngx_peer_connection_t *pc);
#endif
