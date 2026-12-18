/*
 * nginx registers the auth_http module through tables of function pointers and
 * void * (directives, module context, the module itself). Safe C has no rule
 * for a static initializer like these, so they stay plain C here, in a header
 * marked legacy, as ngx_http_mp4_module_tables.h does. Included only by
 * ngx_mail_auth_http_module.c, after the functions they name are declared.
 */

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif


/*
 * ngx_string() casts a string literal to u_char *, which is not a constant
 * in a static initializer when ngx_str_t's data is __counted_by(len), as in
 * safe-c/types/ngx_core.h; the names are arrays instead.
 */
static u_char  ngx_mail_auth_http_name_auth_http[] = "auth_http";
static u_char  ngx_mail_auth_http_name_timeout[] = "auth_http_timeout";
static u_char  ngx_mail_auth_http_name_header[] = "auth_http_header";
static u_char  ngx_mail_auth_http_name_pass_client_cert[] =
    "auth_http_pass_client_cert";

#define ngx_mail_auth_http_name(n)  { sizeof(n) - 1, n }


static ngx_command_t  ngx_mail_auth_http_commands[] = {

    { ngx_mail_auth_http_name(ngx_mail_auth_http_name_auth_http),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE1,
      ngx_mail_auth_http,
      NGX_MAIL_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_mail_auth_http_name(ngx_mail_auth_http_name_timeout),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_auth_http_conf_t, timeout),
      NULL },

    { ngx_mail_auth_http_name(ngx_mail_auth_http_name_header),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_TAKE2,
      ngx_mail_auth_http_header,
      NGX_MAIL_SRV_CONF_OFFSET,
      0,
      NULL },

    { ngx_mail_auth_http_name(ngx_mail_auth_http_name_pass_client_cert),
      NGX_MAIL_MAIN_CONF|NGX_MAIL_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_MAIL_SRV_CONF_OFFSET,
      offsetof(ngx_mail_auth_http_conf_t, pass_client_cert),
      NULL },

      ngx_null_command
};


static ngx_mail_module_t  ngx_mail_auth_http_module_ctx = {
    NULL,                                  /* protocol */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    ngx_mail_auth_http_create_conf,        /* create server configuration */
    ngx_mail_auth_http_merge_conf          /* merge server configuration */
};


ngx_module_t  ngx_mail_auth_http_module = {
    NGX_MODULE_V1,
    &ngx_mail_auth_http_module_ctx,        /* module context */
    ngx_mail_auth_http_commands,           /* module directives */
    NGX_MAIL_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};
