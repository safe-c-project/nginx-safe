/*
 * nginx registers the mp4 module through tables of function pointers and void *
 * (directives, module context, the module itself). Safe C has no rule for a static
 * initializer like these, and __unsafe on a global does not cover its initializer, so
 * they stay plain C here, in a header marked legacy. Included only by
 * ngx_http_mp4_module.c, after the functions they name are declared.
 */

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif


/*
 * ngx_string("mp4") casts a string literal to u_char *, and in a static
 * initializer that cast is not a constant when the field is
 * __counted_by(len), as ngx_str_t's data is in safe-c/types/ngx_http.h;
 * the names are arrays instead.
 */
static u_char  ngx_http_mp4_name_mp4[] = "mp4";
static u_char  ngx_http_mp4_name_buffer_size[] = "mp4_buffer_size";
static u_char  ngx_http_mp4_name_max_buffer_size[] = "mp4_max_buffer_size";
static u_char  ngx_http_mp4_name_start_key_frame[] = "mp4_start_key_frame";

#define ngx_http_mp4_name(n)  { sizeof(n) - 1, n }


static ngx_command_t  ngx_http_mp4_commands[] = {

    { ngx_http_mp4_name(ngx_http_mp4_name_mp4),
      NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS,
      ngx_http_mp4,
      0,
      0,
      NULL },

    { ngx_http_mp4_name(ngx_http_mp4_name_buffer_size),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_mp4_conf_t, buffer_size),
      &ngx_conf_size_nonzero_post },

    { ngx_http_mp4_name(ngx_http_mp4_name_max_buffer_size),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_mp4_conf_t, max_buffer_size),
      &ngx_conf_size_nonzero_post },

    { ngx_http_mp4_name(ngx_http_mp4_name_start_key_frame),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_mp4_conf_t, start_key_frame),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_mp4_module_ctx = {
    NULL,                          /* preconfiguration */
    NULL,                          /* postconfiguration */

    NULL,                          /* create main configuration */
    NULL,                          /* init main configuration */

    NULL,                          /* create server configuration */
    NULL,                          /* merge server configuration */

    ngx_http_mp4_create_conf,      /* create location configuration */
    ngx_http_mp4_merge_conf        /* merge location configuration */
};


ngx_module_t  ngx_http_mp4_module = {
    NGX_MODULE_V1,
    &ngx_http_mp4_module_ctx,      /* module context */
    ngx_http_mp4_commands,         /* module directives */
    NGX_HTTP_MODULE,               /* module type */
    NULL,                          /* init master */
    NULL,                          /* init module */
    NULL,                          /* init process */
    NULL,                          /* init thread */
    NULL,                          /* exit thread */
    NULL,                          /* exit process */
    NULL,                          /* exit master */
    NGX_MODULE_V1_PADDING
};
