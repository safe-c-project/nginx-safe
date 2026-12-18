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

/* from ngx_mail.h: the session is a block of its connection's pool, and the strings are
   blocks of that pool or of the client's buffer. connection is the back pointer to the
   client connection, followed only by ngx_mail_safe.h's accessors, which give a const view:
   a function holding only the session cannot close the connection that frees it.
   Plain pointer fields of a restated struct are owners to the checker, so the session's
   borrows are _Unchecked, each read by one accessor: ctx, main_conf and srv_conf (module
   arrays; the confs outlive every session), addr_text (the listen's, configuration), proxy
   (a block of the connection's pool, null until ngx_mail_proxy_init). */
typedef struct {
    uint32_t                signature;         /* "MAIL" */

    ngx_connection_t       *_Unchecked connection;

    ngx_str_t               out;
    ngx_buf_t              *buffer;

    void                  **_Unchecked ctx;
    void                  **_Unchecked main_conf;
    void                  **_Unchecked srv_conf;

    ngx_resolver_ctx_t     *resolver_ctx;

    ngx_mail_proxy_ctx_t   *_Unchecked _Nullable proxy;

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

    ngx_str_t              *_Unchecked addr_text;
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

/* from ngx_mail.h, unchanged: configuration blocks */
typedef struct {
    void                  **main_conf;
    void                  **srv_conf;
} ngx_mail_conf_ctx_t;

typedef struct {
    ngx_mail_conf_ctx_t    *ctx;
    ngx_str_t               addr_text;
    unsigned                ssl:1;
    unsigned                proxy_protocol:1;
} ngx_mail_addr_conf_t;

/* from ngx_mail.h, unchanged: a server's configuration; protocol is one of the protocol
   modules' static structs, error_log and ctx are configuration blocks */
typedef struct {
    ngx_mail_protocol_t    *protocol;

    ngx_msec_t              timeout;
    ngx_msec_t              resolver_timeout;

    ngx_uint_t              max_errors;

    ngx_str_t               server_name;

    u_char                 *file_name;
    ngx_uint_t              line;

    ngx_resolver_t         *resolver;
    ngx_log_t              *error_log;

    /* server ctx */
    ngx_mail_conf_ctx_t    *ctx;

    ngx_uint_t              listen;  /* unsigned  listen:1; */
} ngx_mail_core_srv_conf_t;

/* from ngx_mail.h, unchanged: the strings are literals */
struct ngx_mail_protocol_s {
    ngx_str_t                   name;
    ngx_str_t                   alpn;
    in_port_t                   port[4];
    ngx_uint_t                  type;

    ngx_mail_init_session_pt    init_session;
    ngx_mail_init_protocol_pt   init_protocol;
    ngx_mail_parse_command_pt   parse_command;
    ngx_mail_auth_state_pt      auth_state;

    ngx_str_t                   internal_server_error;
    ngx_str_t                   cert_error;
    ngx_str_t                   no_cert;
};

/* from ngx_mail.h: the log handler's data; client is the connection's address text,
   session the connection's session */
typedef struct {
    ngx_str_t              *_Unchecked client;
    ngx_mail_session_t     *_Unchecked _Nullable session;
} ngx_mail_log_ctx_t;

/* from ngx_event_connect.h: connection is null until ngx_event_connect_peer makes one;
   name, sockaddr and local are the configuration's; data is the balancer's */
struct ngx_peer_connection_s {
    ngx_connection_t                *_Nullable connection;

    struct sockaddr                 *sockaddr;
    socklen_t                        socklen;
    ngx_str_t                       *name;

    ngx_uint_t                       tries;
    ngx_msec_t                       start_time;

    ngx_event_get_peer_pt            get;
    ngx_event_free_peer_pt           free;
    ngx_event_notify_peer_pt         notify;
    void                            *_Unchecked _Nullable data;

#if (NGX_SSL || NGX_COMPAT)
    ngx_event_set_peer_session_pt    set_session;
    ngx_event_save_peer_session_pt   save_session;
#endif

    ngx_addr_t                      *_Nullable local;

    int                              type;
    int                              rcvbuf;
    int                              sndbuf;

    ngx_log_t                       *log;

#if (NGX_HTTP_UPSTREAM_SID || NGX_COMPAT)
    ngx_str_t                       *_Nullable hint;
    ngx_str_t                       *_Nullable sid;
#endif

    unsigned                         cached:1;
    unsigned                         transparent:1;
    unsigned                         so_keepalive:1;
    unsigned                         down:1;

                                     /* ngx_connection_log_error_e */
    unsigned                         log_error:2;

    NGX_COMPAT_BEGIN(1)
    NGX_COMPAT_END
};

/* from ngx_mail.h: the proxy's state, a block of the client's pool, as is buffer */
typedef struct {
    ngx_peer_connection_t   upstream;
    ngx_buf_t              *buffer;
    ngx_uint_t              proxy_protocol;  /* unsigned  proxy_protocol:2; */
} ngx_mail_proxy_ctx_t;

/* from ngx_mail.h: a mail module's context, a static struct of the module; protocol is
   a protocol module's static struct */
typedef struct {
    ngx_mail_protocol_t        *_Static _Nullable protocol;

    void                       *(*create_main_conf)(ngx_conf_t *cf);
    char                       *(*init_main_conf)(ngx_conf_t *cf, void *conf);

    void                       *(*create_srv_conf)(ngx_conf_t *cf);
    char                       *(*merge_srv_conf)(ngx_conf_t *cf, void *prev,
                                                  void *conf);
} ngx_mail_module_t;

/* they free nothing and keep no pointer they are passed */
void ngx_close_connection(ngx_connection_t *c);
void ngx_encode_base64(ngx_str_t *dst, ngx_str_t *src);
ngx_int_t ngx_decode_base64(ngx_str_t *dst, ngx_str_t *src);
ngx_int_t ngx_mail_realip_handler(ngx_mail_session_t *s);
/* they may close c, which frees its session */
void ngx_mail_close_connection(ngx_connection_t *c);
void ngx_mail_internal_server_error(ngx_connection_t *c);
void ngx_mail_session_internal_server_error(ngx_mail_session_t *s);
void ngx_mail_send(ngx_event_t *wev);
void ngx_mail_auth_http_init(ngx_connection_t *c);
void ngx_mail_proxy_init(ngx_connection_t *c, ngx_addr_t *peer);
/* prefix has len bytes */
ngx_int_t ngx_mail_auth_cram_md5_salt(ngx_mail_session_t *s, const ngx_connection_t *c,
    char *__counted_by(len) prefix, size_t len);
/* as nginx declares them: they free nothing and keep no pointer they are passed */
ngx_int_t ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags);
ngx_int_t ngx_handle_write_event(ngx_event_t *wev, size_t lowat);
ngx_int_t ngx_event_connect_peer(ngx_peer_connection_t *pc);
#endif
