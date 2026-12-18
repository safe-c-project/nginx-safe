
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <nginx.h>
#include <ngx_safe_c.h>
#include "ngx_safe_types.h"
#include "ngx_safe_log.h"


/* cmcf->variables and prefix_variables are arrays of ngx_http_variable_t,
   variables_keys->keys one of ngx_hash_key_t */
NGX_ARRAY_OF(ngx_http_variable_array, ngx_http_variable_t)
NGX_ARRAY_OF(ngx_http_hash_key_array, ngx_hash_key_t)

/* the offsets the table below keeps in data */
NGX_FIELD_AT_OF(ngx_http_request_str_at, ngx_http_request_t, ngx_str_t)
NGX_FIELD_AT_OF(ngx_http_request_size_at, ngx_http_request_t, size_t)
NGX_FIELD_AT_PTR_OF(ngx_http_request_header_at, ngx_http_request_t,
                    ngx_table_elt_t)
NGX_FIELD_AT_OF(ngx_http_proxy_protocol_str_at, ngx_proxy_protocol_t,
                ngx_str_t)
NGX_FIELD_AT_OF(ngx_http_proxy_protocol_port_at, ngx_proxy_protocol_t,
                in_port_t)


/*
 * The values of variables_keys and of variables_hash are variables: only
 * ngx_http_add_variable adds a key to them, with the variable as its value.
 */
__unsafe static ngx_http_variable_t *_Nullable
ngx_http_variable_of_key(void *_Nullable value)
{
    return value;
}


/* the variable a key of variables_keys stands for, as above */
__unsafe static ngx_http_variable_t *_Nullable
ngx_http_variable_key_value(const ngx_hash_key_t *key)
{
    return key->value;
}


/*
 * A variable of its own in pool: it holds its name (a block of the same
 * pool), its handlers and integers, nothing a pool block may not hold.
 */
__unsafe static ngx_http_variable_t *_Nullable
ngx_http_variable_alloc(ngx_pool_t *pool)
{
    return ngx_palloc(pool, sizeof(ngx_http_variable_t));
}


/* the key is v's name, a block of the same pool as v */
__unsafe static ngx_int_t
ngx_http_variable_add_key(ngx_http_core_main_conf_t *cmcf,
    ngx_http_variable_t *v)
{
    return ngx_hash_add_key(cmcf->variables_keys, &v->name, v, 0);
}


/*
 * variables_keys, a block of the temporary pool whose pointers (its pools and
 * key arrays) ngx_hash_keys_array_init sets: a pool block holding pointers
 * of nginx's struct is refused in checked code.
 */
__unsafe static ngx_int_t
ngx_http_variables_keys_init(ngx_conf_t *cf, ngx_http_core_main_conf_t *cmcf)
{
    cmcf->variables_keys = ngx_pcalloc(cf->temp_pool,
                                       sizeof(ngx_hash_keys_arrays_t));
    if (cmcf->variables_keys == NULL) {
        return NGX_ERROR;
    }

    cmcf->variables_keys->pool = cf->pool;
    cmcf->variables_keys->temp_pool = cf->pool;

    return ngx_hash_keys_array_init(cmcf->variables_keys, NGX_HASH_SMALL);
}


/*
 * r->variables holds one value per indexed variable: ngx_http_create_request
 * and ngx_http_subrequest allocate cmcf->variables.nelts of them.
 */
__unsafe static ngx_http_variable_value_t *__bidi_indexable
ngx_http_request_variables(ngx_http_request_t *r,
    ngx_http_core_main_conf_t *cmcf)
{
    return __unsafe_forge_bidi_indexable(ngx_http_variable_value_t *,
               r->variables,
               cmcf->variables.nelts * sizeof(ngx_http_variable_value_t));
}


static ngx_http_variable_t *_Nullable ngx_http_add_prefix_variable(ngx_conf_t *cf,
    ngx_str_t *name, ngx_uint_t flags);

static ngx_int_t ngx_http_variable_request(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
#if 0
static void ngx_http_variable_request_set(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
#endif
static ngx_int_t ngx_http_variable_request_get_size(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_header(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_variable_cookies(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_headers_internal(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data, u_char sep);

static ngx_int_t ngx_http_variable_unknown_header_in(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_unknown_header_out(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_unknown_trailer_out(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_line(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_cookie(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_argument(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
#if (NGX_HAVE_TCP_INFO)
static ngx_int_t ngx_http_variable_tcpinfo(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
#endif

static ngx_int_t ngx_http_variable_content_length(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_host(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_binary_remote_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_remote_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_remote_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_proxy_protocol_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_proxy_protocol_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_proxy_protocol_tlv(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_server_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_server_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_scheme(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_https(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_is_request_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static void ngx_http_variable_set_args(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_is_args(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_document_root(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_realpath_root(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_filename(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_server_name(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_method(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_remote_user(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_bytes_sent(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_body_bytes_sent(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_pipe(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_completion(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_body(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_body_file(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_length(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_time(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_request_id(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_status(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_variable_sent_content_type(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_sent_content_length(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_sent_location(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_sent_last_modified(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_sent_connection(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_sent_keep_alive(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_sent_transfer_encoding(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static void ngx_http_variable_set_limit_rate(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_variable_connection(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_connection_requests(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_connection_time(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_variable_nginx_version(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_hostname(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_pid(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_msec(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_time_iso8601(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_variable_time_local(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);

/*
 * TODO:
 *     Apache CGI: AUTH_TYPE, PATH_INFO (null), PATH_TRANSLATED
 *                 REMOTE_HOST (null), REMOTE_IDENT (null),
 *                 SERVER_SOFTWARE
 *
 *     Apache SSI: DOCUMENT_NAME, LAST_MODIFIED, USER_NAME (file owner)
 */

/*
 * the $http_host, $http_user_agent, $http_referer, and $http_via
 * variables may be handled by generic
 * ngx_http_variable_unknown_header_in(), but for performance reasons
 * they are handled using dedicated entries
 */

/* only read: each entry is copied into the variable it adds */
static const ngx_http_variable_t  ngx_http_core_variables[] = {

    { ngx_string("http_host"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_in.host), 0, 0 },

    { ngx_string("http_user_agent"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_in.user_agent), 0, 0 },

    { ngx_string("http_referer"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_in.referer), 0, 0 },

#if (NGX_HTTP_GZIP)
    { ngx_string("http_via"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_in.via), 0, 0 },
#endif

#if (NGX_HTTP_X_FORWARDED_FOR)
    { ngx_string("http_x_forwarded_for"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_in.x_forwarded_for), 0, 0 },
#endif

    { ngx_string("http_cookie"), NULL, ngx_http_variable_cookies,
      offsetof(ngx_http_request_t, headers_in.cookie), 0, 0 },

    { ngx_string("content_length"), NULL, ngx_http_variable_content_length,
      0, 0, 0 },

    { ngx_string("content_type"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_in.content_type), 0, 0 },

    { ngx_string("host"), NULL, ngx_http_variable_host, 0, 0, 0 },

    { ngx_string("binary_remote_addr"), NULL,
      ngx_http_variable_binary_remote_addr, 0, 0, 0 },

    { ngx_string("remote_addr"), NULL, ngx_http_variable_remote_addr, 0, 0, 0 },

    { ngx_string("remote_port"), NULL, ngx_http_variable_remote_port, 0, 0, 0 },

    { ngx_string("proxy_protocol_addr"), NULL,
      ngx_http_variable_proxy_protocol_addr,
      offsetof(ngx_proxy_protocol_t, src_addr), 0, 0 },

    { ngx_string("proxy_protocol_port"), NULL,
      ngx_http_variable_proxy_protocol_port,
      offsetof(ngx_proxy_protocol_t, src_port), 0, 0 },

    { ngx_string("proxy_protocol_server_addr"), NULL,
      ngx_http_variable_proxy_protocol_addr,
      offsetof(ngx_proxy_protocol_t, dst_addr), 0, 0 },

    { ngx_string("proxy_protocol_server_port"), NULL,
      ngx_http_variable_proxy_protocol_port,
      offsetof(ngx_proxy_protocol_t, dst_port), 0, 0 },

    { ngx_string("proxy_protocol_tlv_"), NULL,
      ngx_http_variable_proxy_protocol_tlv,
      0, NGX_HTTP_VAR_PREFIX, 0 },

    { ngx_string("server_addr"), NULL, ngx_http_variable_server_addr, 0, 0, 0 },

    { ngx_string("server_port"), NULL, ngx_http_variable_server_port, 0, 0, 0 },

    { ngx_string("server_protocol"), NULL, ngx_http_variable_request,
      offsetof(ngx_http_request_t, http_protocol), 0, 0 },

    { ngx_string("scheme"), NULL, ngx_http_variable_scheme, 0, 0, 0 },

    { ngx_string("https"), NULL, ngx_http_variable_https, 0, 0, 0 },

    { ngx_string("request_port"), NULL,
      ngx_http_variable_request_port, 0, 0, 0 },

    { ngx_string("is_request_port"), NULL,
      ngx_http_variable_is_request_port, 0, 0, 0 },

    { ngx_string("request_uri"), NULL, ngx_http_variable_request,
      offsetof(ngx_http_request_t, unparsed_uri), 0, 0 },

    { ngx_string("uri"), NULL, ngx_http_variable_request,
      offsetof(ngx_http_request_t, uri),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("document_uri"), NULL, ngx_http_variable_request,
      offsetof(ngx_http_request_t, uri),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("request"), NULL, ngx_http_variable_request_line, 0, 0, 0 },

    { ngx_string("document_root"), NULL,
      ngx_http_variable_document_root, 0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("realpath_root"), NULL,
      ngx_http_variable_realpath_root, 0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("query_string"), NULL, ngx_http_variable_request,
      offsetof(ngx_http_request_t, args),
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("args"),
      ngx_http_variable_set_args,
      ngx_http_variable_request,
      offsetof(ngx_http_request_t, args),
      NGX_HTTP_VAR_CHANGEABLE|NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("is_args"), NULL, ngx_http_variable_is_args,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("request_filename"), NULL,
      ngx_http_variable_request_filename, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("server_name"), NULL, ngx_http_variable_server_name, 0, 0, 0 },

    { ngx_string("request_method"), NULL,
      ngx_http_variable_request_method, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("remote_user"), NULL, ngx_http_variable_remote_user, 0, 0, 0 },

    { ngx_string("bytes_sent"), NULL, ngx_http_variable_bytes_sent,
      0, 0, 0 },

    { ngx_string("body_bytes_sent"), NULL, ngx_http_variable_body_bytes_sent,
      0, 0, 0 },

    { ngx_string("pipe"), NULL, ngx_http_variable_pipe,
      0, 0, 0 },

    { ngx_string("request_completion"), NULL,
      ngx_http_variable_request_completion,
      0, 0, 0 },

    { ngx_string("request_body"), NULL,
      ngx_http_variable_request_body,
      0, 0, 0 },

    { ngx_string("request_body_file"), NULL,
      ngx_http_variable_request_body_file,
      0, 0, 0 },

    { ngx_string("request_length"), NULL, ngx_http_variable_request_length,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("request_time"), NULL, ngx_http_variable_request_time,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("request_id"), NULL,
      ngx_http_variable_request_id,
      0, 0, 0 },

    { ngx_string("status"), NULL,
      ngx_http_variable_status, 0,
      NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("sent_http_content_type"), NULL,
      ngx_http_variable_sent_content_type, 0, 0, 0 },

    { ngx_string("sent_http_content_length"), NULL,
      ngx_http_variable_sent_content_length, 0, 0, 0 },

    { ngx_string("sent_http_location"), NULL,
      ngx_http_variable_sent_location, 0, 0, 0 },

    { ngx_string("sent_http_last_modified"), NULL,
      ngx_http_variable_sent_last_modified, 0, 0, 0 },

    { ngx_string("sent_http_connection"), NULL,
      ngx_http_variable_sent_connection, 0, 0, 0 },

    { ngx_string("sent_http_keep_alive"), NULL,
      ngx_http_variable_sent_keep_alive, 0, 0, 0 },

    { ngx_string("sent_http_transfer_encoding"), NULL,
      ngx_http_variable_sent_transfer_encoding, 0, 0, 0 },

    { ngx_string("sent_http_cache_control"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_out.cache_control), 0, 0 },

    { ngx_string("sent_http_link"), NULL, ngx_http_variable_header,
      offsetof(ngx_http_request_t, headers_out.link), 0, 0 },

    { ngx_string("limit_rate"), ngx_http_variable_set_limit_rate,
      ngx_http_variable_request_get_size,
      offsetof(ngx_http_request_t, limit_rate),
      NGX_HTTP_VAR_CHANGEABLE|NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("connection"), NULL,
      ngx_http_variable_connection, 0, 0, 0 },

    { ngx_string("connection_requests"), NULL,
      ngx_http_variable_connection_requests, 0, 0, 0 },

    { ngx_string("connection_time"), NULL, ngx_http_variable_connection_time,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("nginx_version"), NULL, ngx_http_variable_nginx_version,
      0, 0, 0 },

    { ngx_string("hostname"), NULL, ngx_http_variable_hostname,
      0, 0, 0 },

    { ngx_string("pid"), NULL, ngx_http_variable_pid,
      0, 0, 0 },

    { ngx_string("msec"), NULL, ngx_http_variable_msec,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("time_iso8601"), NULL, ngx_http_variable_time_iso8601,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("time_local"), NULL, ngx_http_variable_time_local,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

#if (NGX_HAVE_TCP_INFO)
    { ngx_string("tcpinfo_rtt"), NULL, ngx_http_variable_tcpinfo,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("tcpinfo_rttvar"), NULL, ngx_http_variable_tcpinfo,
      1, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("tcpinfo_snd_cwnd"), NULL, ngx_http_variable_tcpinfo,
      2, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("tcpinfo_rcv_space"), NULL, ngx_http_variable_tcpinfo,
      3, NGX_HTTP_VAR_NOCACHEABLE, 0 },
#endif

    { ngx_string("http_"), NULL, ngx_http_variable_unknown_header_in,
      0, NGX_HTTP_VAR_PREFIX, 0 },

    { ngx_string("sent_http_"), NULL, ngx_http_variable_unknown_header_out,
      0, NGX_HTTP_VAR_PREFIX, 0 },

    { ngx_string("sent_trailer_"), NULL, ngx_http_variable_unknown_trailer_out,
      0, NGX_HTTP_VAR_PREFIX, 0 },

    { ngx_string("cookie_"), NULL, ngx_http_variable_cookie,
      0, NGX_HTTP_VAR_PREFIX, 0 },

    { ngx_string("arg_"), NULL, ngx_http_variable_argument,
      0, NGX_HTTP_VAR_NOCACHEABLE|NGX_HTTP_VAR_PREFIX, 0 },

      ngx_http_null_variable
};


#include "ngx_http_variables_tables.h"


/* one per thread, as the events that evaluate variables run on one */
static _Thread_local ngx_uint_t  ngx_http_variable_depth = 100;


ngx_http_variable_t *
ngx_http_add_variable(ngx_conf_t *cf, ngx_str_t *name, ngx_uint_t flags)
{
    ngx_int_t                   rc;
    ngx_uint_t                  i;
    u_char                     *data;
    ngx_hash_key_t             *key;
    ngx_http_variable_t        *v;
    ngx_hash_keys_arrays_t     *keys;
    ngx_http_core_main_conf_t  *cmcf;

    if (name->len == 0) {
        NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                          "invalid variable name \"$\"");
        return NULL;
    }

    if (flags & NGX_HTTP_VAR_PREFIX) {
        return ngx_http_add_prefix_variable(cf, name, flags);
    }

    cmcf = ngx_safe_http_core_main_conf_cf(cf);

    /* null once the variables are hashed, after the configuration is read */
    keys = cmcf->variables_keys;
    if (keys == NULL) {
        return NULL;
    }

    key = ngx_http_hash_key_array_elts(&keys->keys);
    for (i = 0; i < keys->keys.nelts; i++) {
        if (name->len != key[i].key.len
            || ngx_strncasecmp(name->data, key[i].key.data, name->len) != 0)
        {
            continue;
        }

        v = ngx_http_variable_key_value(&key[i]);
        if (v == NULL) {
            return NULL;
        }

        if (!(v->flags & NGX_HTTP_VAR_CHANGEABLE)) {
            NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                              "the duplicate \"%V\" variable",
                              NGX_SAFE_STR(name));
            return NULL;
        }

        if (!(flags & NGX_HTTP_VAR_WEAK)) {
            v->flags &= ~NGX_HTTP_VAR_WEAK;
        }

        return v;
    }

    v = ngx_http_variable_alloc(cf->pool);
    if (v == NULL) {
        return NULL;
    }

    data = ngx_pnalloc(cf->pool, name->len);
    if (data == NULL) {
        return NULL;
    }

    ngx_strlow(data, name->data, name->len);

    /* data is a block of the pool that holds v */
    ngx_safe_str_set(&v->name, data, name->len);

    ngx_safe_http_variable_set_set(v, NULL);
    ngx_safe_http_variable_set_get(v, NULL);
    v->data = 0;
    v->flags = flags;
    v->index = 0;

    rc = ngx_http_variable_add_key(cmcf, v);

    if (rc == NGX_ERROR) {
        return NULL;
    }

    if (rc == NGX_BUSY) {
        NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                          "conflicting variable name \"%V\"",
                          NGX_SAFE_STR(name));
        return NULL;
    }

    return v;
}


static ngx_http_variable_t *_Nullable
ngx_http_add_prefix_variable(ngx_conf_t *cf, ngx_str_t *name, ngx_uint_t flags)
{
    ngx_uint_t                  i;
    u_char                     *data;
    ngx_http_variable_t        *v, *pv;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_safe_http_core_main_conf_cf(cf);

    pv = ngx_http_variable_array_elts(&cmcf->prefix_variables);
    for (i = 0; i < cmcf->prefix_variables.nelts; i++) {
        if (name->len != pv[i].name.len
            || ngx_strncasecmp(name->data, pv[i].name.data, name->len) != 0)
        {
            continue;
        }

        v = &pv[i];

        if (!(v->flags & NGX_HTTP_VAR_CHANGEABLE)) {
            NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                              "the duplicate \"%V\" variable",
                              NGX_SAFE_STR(name));
            return NULL;
        }

        if (!(flags & NGX_HTTP_VAR_WEAK)) {
            v->flags &= ~NGX_HTTP_VAR_WEAK;
        }

        return v;
    }

    v = ngx_http_variable_array_push(&cmcf->prefix_variables);
    if (v == NULL) {
        return NULL;
    }

    data = ngx_pnalloc(cf->pool, name->len);
    if (data == NULL) {
        return NULL;
    }

    ngx_strlow(data, name->data, name->len);

    /* data is a block of the pool that holds v */
    ngx_safe_str_set(&v->name, data, name->len);

    ngx_safe_http_variable_set_set(v, NULL);
    ngx_safe_http_variable_set_get(v, NULL);
    v->data = 0;
    v->flags = flags;
    v->index = 0;

    return v;
}


ngx_int_t
ngx_http_get_variable_index(ngx_conf_t *cf, ngx_str_t *name)
{
    ngx_uint_t                  i;
    u_char                     *data;
    ngx_http_variable_t        *v, *vars;
    ngx_http_core_main_conf_t  *cmcf;

    if (name->len == 0) {
        NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                          "invalid variable name \"$\"");
        return NGX_ERROR;
    }

    cmcf = ngx_safe_http_core_main_conf_cf(cf);

    if (cmcf->variables.elts == NULL) {
        if (ngx_http_variable_array_init(&cmcf->variables, cf->pool, 4)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

    } else {
        vars = ngx_http_variable_array_elts(&cmcf->variables);

        for (i = 0; i < cmcf->variables.nelts; i++) {
            if (name->len != vars[i].name.len
                || ngx_strncasecmp(name->data, vars[i].name.data, name->len)
                   != 0)
            {
                continue;
            }

            return i;
        }
    }

    v = ngx_http_variable_array_push(&cmcf->variables);
    if (v == NULL) {
        return NGX_ERROR;
    }

    data = ngx_pnalloc(cf->pool, name->len);
    if (data == NULL) {
        return NGX_ERROR;
    }

    ngx_strlow(data, name->data, name->len);

    /* data is a block of the pool that holds v */
    ngx_safe_str_set(&v->name, data, name->len);

    ngx_safe_http_variable_set_set(v, NULL);
    ngx_safe_http_variable_set_get(v, NULL);
    v->data = 0;
    v->flags = 0;
    v->index = cmcf->variables.nelts - 1;

    return v->index;
}


ngx_http_variable_value_t *
ngx_http_get_indexed_variable(ngx_http_request_t *r, ngx_uint_t index)
{
    ngx_http_variable_t        *v;
    ngx_http_variable_value_t  *vars;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_safe_http_core_main_conf(r);

    if (cmcf->variables.nelts <= index) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, ngx_safe_request_log(r), 0,
                     "unknown variable index: %ui", NGX_SAFE_UINT(index));
        return NULL;
    }

    vars = ngx_http_request_variables(r, cmcf);

    if (vars[index].not_found || vars[index].valid) {
        return &vars[index];
    }

    v = ngx_http_variable_array_at(&cmcf->variables, index);

    if (ngx_http_variable_depth == 0) {
        NGX_SAFE_LOG(NGX_LOG_ERR, ngx_safe_request_log(r), 0,
                     "cycle while evaluating variable \"%V\"",
                     NGX_SAFE_STR(&v->name));
        return NULL;
    }

    ngx_http_variable_depth--;

    if (ngx_safe_http_variable_get(v, r, &vars[index], v->data) == NGX_OK) {
        ngx_http_variable_depth++;

        if (v->flags & NGX_HTTP_VAR_NOCACHEABLE) {
            vars[index].no_cacheable = 1;
        }

        return &vars[index];
    }

    ngx_http_variable_depth++;

    vars[index].valid = 0;
    vars[index].not_found = 1;

    return NULL;
}


ngx_http_variable_value_t *
ngx_http_get_flushed_variable(ngx_http_request_t *r, ngx_uint_t index)
{
    ngx_http_variable_value_t  *v, *vars;

    /* the index is checked here too: nginx read r->variables[index] first */
    vars = ngx_http_request_variables(r, ngx_safe_http_core_main_conf(r));
    v = &vars[index];

    if (v->valid || v->not_found) {
        if (!v->no_cacheable) {
            return v;
        }

        v->valid = 0;
        v->not_found = 0;
    }

    return ngx_http_get_indexed_variable(r, index);
}


ngx_http_variable_value_t *
ngx_http_get_variable(ngx_http_request_t *r, ngx_str_t *name, ngx_uint_t key)
{
    size_t                      len;
    ngx_uint_t                  i, n;
    ngx_http_variable_t        *v, *pv;
    ngx_http_variable_value_t  *vv;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_safe_http_core_main_conf(r);

    v = ngx_http_variable_of_key(ngx_hash_find(&cmcf->variables_hash, key,
                                               name->data, name->len));

    if (v) {
        if (v->flags & NGX_HTTP_VAR_INDEXED) {
            return ngx_http_get_flushed_variable(r, v->index);
        }

        if (ngx_http_variable_depth == 0) {
            NGX_SAFE_LOG(NGX_LOG_ERR, ngx_safe_request_log(r), 0,
                         "cycle while evaluating variable \"%V\"",
                         NGX_SAFE_STR(name));
            return NULL;
        }

        ngx_http_variable_depth--;

        vv = ngx_safe_var_alloc(r->pool);

        if (vv && ngx_safe_http_variable_get(v, r, vv, v->data) == NGX_OK) {
            ngx_http_variable_depth++;
            return vv;
        }

        ngx_http_variable_depth++;
        return NULL;
    }

    vv = ngx_safe_var_alloc(r->pool);
    if (vv == NULL) {
        return NULL;
    }

    len = 0;

    pv = ngx_http_variable_array_elts(&cmcf->prefix_variables);
    n = cmcf->prefix_variables.nelts;

    for (i = 0; i < cmcf->prefix_variables.nelts; i++) {
        if (name->len >= pv[i].name.len && name->len > len
            && ngx_memcmp(name->data, pv[i].name.data, pv[i].name.len) == 0)
        {
            len = pv[i].name.len;
            n = i;
        }
    }

    if (n != cmcf->prefix_variables.nelts) {
        /* the prefix handler is passed the name (ngx_safe_types.h) */
        if (ngx_safe_http_variable_get(&pv[n], r, vv, (uintptr_t) name)
            == NGX_OK)
        {
            return vv;
        }

        return NULL;
    }

    vv->not_found = 1;

    return vv;
}


static ngx_int_t
ngx_http_variable_request(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_str_t  *s;

    s = ngx_http_request_str_at(r, data);

    if (s->data) {
        ngx_safe_var_set(v, s->data, s->len);

    } else {
        v->not_found = 1;
    }

    return NGX_OK;
}


#if 0

static void
ngx_http_variable_request_set(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t  *s;

    s = (ngx_str_t *) ((char *) r + data);

    s->len = v->len;
    s->data = v->data;
}

#endif


static ngx_int_t
ngx_http_variable_request_get_size(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    size_t   *sp, len;
    u_char   *p;

    sp = ngx_http_request_size_at(r, data);

    p = ngx_pnalloc(r->pool, NGX_SIZE_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    NGX_SAFE_SNPRINTF(&len, p, NGX_SIZE_T_LEN, "%uz", NGX_SAFE_SIZE(*sp));
    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_header(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    return ngx_http_variable_headers_internal(r, v, data, ',');
}


static ngx_int_t
ngx_http_variable_cookies(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_headers_internal(r, v, data, ';');
}


static ngx_int_t
ngx_http_variable_headers_internal(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data, u_char sep)
{
    size_t            len;
    u_char           *p, *start, *end;
    ngx_table_elt_t  *h, *th;

    h = ngx_http_request_header_at(r, data);

    len = 0;

    for (th = h; th; th = ngx_safe_header_next(th)) {

        if (th->hash == 0) {
            continue;
        }

        len += th->value.len + 2;
    }

    if (len == 0 || h == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    len -= 2;

    if (ngx_safe_header_next(h) == NULL) {
        ngx_safe_var_set(v, h->value.data, h->value.len);

        return NGX_OK;
    }

    start = ngx_pnalloc(r->pool, len);
    if (start == NULL) {
        return NGX_ERROR;
    }

    p = start;
    end = start + len;

    for (th = h; th; th = ngx_safe_header_next(th)) {

        if (th->hash == 0) {
            continue;
        }

        p = ngx_safe_cpymem(p, th->value.data, th->value.len);

        if (p == end) {
            break;
        }

        *p++ = sep; *p++ = ' ';
    }

    ngx_safe_var_set(v, start, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_unknown_header_in(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_unknown_header(r, v,
                                            ngx_safe_http_variable_name(r, data),
                                            &r->headers_in.headers.part,
                                            sizeof("http_") - 1);
}


static ngx_int_t
ngx_http_variable_unknown_header_out(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_unknown_header(r, v,
                                            ngx_safe_http_variable_name(r, data),
                                            &r->headers_out.headers.part,
                                            sizeof("sent_http_") - 1);
}


static ngx_int_t
ngx_http_variable_unknown_trailer_out(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_unknown_header(r, v,
                                            ngx_safe_http_variable_name(r, data),
                                            &r->headers_out.trailers.part,
                                            sizeof("sent_trailer_") - 1);
}


/* the header's name is var after prefix, with '-' read as '_', in any case */
static ngx_int_t
ngx_http_unknown_header_match(ngx_table_elt_t *header, ngx_str_t *var,
    size_t prefix)
{
    u_char      ch;
    ngx_uint_t  n;

    if (header->hash == 0) {
        return NGX_DECLINED;
    }

    if (var->len < prefix || header->key.len != var->len - prefix) {
        return NGX_DECLINED;
    }

    for (n = 0; n < var->len - prefix; n++) {
        ch = header->key.data[n];

        if (ch >= 'A' && ch <= 'Z') {
            ch |= 0x20;

        } else if (ch == '-') {
            ch = '_';
        }

        if (var->data[n + prefix] != ch) {
            return NGX_DECLINED;
        }
    }

    return NGX_OK;
}


/*
 * Two passes over the list, one to size the value and one to copy it, with
 * no header changed in between: nginx linked the matches through their next
 * fields, which the combining of fastcgi, scgi and uwsgi params also reads
 * (nginx fixed it so in 38592ee37). The copy stops at the end of the value it
 * sized.
 */
ngx_int_t
ngx_http_variable_unknown_header(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, ngx_str_t *var,
    ngx_list_part_t *part, size_t prefix)
{
    u_char           *p, *start, *end;
    size_t            len;
    ngx_uint_t        i;
    ngx_list_part_t  *first, *next;
    ngx_table_elt_t  *header, *h;

    h = NULL;
    first = part;
    len = 0;

    for ( ;; ) {
        header = ngx_safe_header_part_elts(part);

        for (i = 0; i < part->nelts; i++) {
            if (ngx_http_unknown_header_match(&header[i], var, prefix)
                != NGX_OK)
            {
                continue;
            }

            len += header[i].value.len + 2;

            h = &header[i];
        }

        next = ngx_safe_list_next_part(part);
        if (next == NULL) {
            break;
        }

        part = next;
    }

    if (h == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    len -= 2;

    if (len == h->value.len) {
        ngx_safe_var_set(v, h->value.data, h->value.len);

        return NGX_OK;
    }

    start = ngx_pnalloc(r->pool, len);
    if (start == NULL) {
        return NGX_ERROR;
    }

    p = start;
    end = start + len;

    for (part = first; part; part = ngx_safe_list_next_part(part)) {
        header = ngx_safe_header_part_elts(part);

        for (i = 0; i < part->nelts; i++) {
            if (ngx_http_unknown_header_match(&header[i], var, prefix)
                != NGX_OK)
            {
                continue;
            }

            p = ngx_safe_cpymem(p, header[i].value.data,
                                header[i].value.len);

            if (p == end) {
                goto done;
            }

            *p++ = ','; *p++ = ' ';
        }
    }

done:

    ngx_safe_var_set(v, start, len);

    return NGX_OK;
}


/*
 * Before the request line is kept in r->request_line it runs from
 * r->request_start to the end of the bytes read into r->header_in, the
 * buffer that ngx_http_parse_request_line found it in.
 */
__unsafe static u_char *__bidi_indexable
ngx_http_variable_request_start(ngx_http_request_t *r)
{
    if (r->request_start == NULL) {
        return NULL;
    }

    return __unsafe_forge_bidi_indexable(u_char *, r->request_start,
                                         r->header_in->last - r->request_start);
}


static ngx_int_t
ngx_http_variable_request_line(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char     *p, *s, *last;
    ngx_buf_t  *b;

    if (r->request_line.data == NULL) {
        s = ngx_http_variable_request_start(r);
        b = r->header_in;

        if (s == NULL || b == NULL) {
            v->not_found = 1;
            return NGX_OK;
        }

        last = s + ((uintptr_t) b->last - (uintptr_t) r->request_start);

        for (p = s; p < last; p++) {
            if (*p == CR || *p == LF) {
                break;
            }
        }

        /* s is r->header_in's, which lives as long as r */
        ngx_safe_str_set(&r->request_line, s, p - s);
    }

    ngx_safe_var_set(v, r->request_line.data, r->request_line.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_cookie(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_str_t *name = ngx_safe_http_variable_name(r, data);

    ngx_str_t  cookie, s;

    /* name outlives s */
    ngx_safe_str_set(&s, name->data + sizeof("cookie_") - 1,
                     name->len - (sizeof("cookie_") - 1));

    if (ngx_http_parse_cookie_lines(r, r->headers_in.cookie, &s, &cookie)
        == NULL)
    {
        v->not_found = 1;
        return NGX_OK;
    }

    ngx_safe_var_set(v, cookie.data, cookie.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_argument(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_str_t *name = ngx_safe_http_variable_name(r, data);

    u_char     *arg;
    size_t      len;
    ngx_str_t   value;

    len = name->len - (sizeof("arg_") - 1);
    arg = name->data + sizeof("arg_") - 1;

    if (len == 0 || ngx_http_arg(r, arg, len, &value) != NGX_OK) {
        v->not_found = 1;
        return NGX_OK;
    }

    ngx_safe_var_set(v, value.data, value.len);

    return NGX_OK;
}


#if (NGX_HAVE_TCP_INFO)

static ngx_int_t
ngx_http_variable_tcpinfo(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    u_char          *p;
    size_t           n;
    struct tcp_info  ti;
    socklen_t        len;
    uint32_t         value;

    len = sizeof(struct tcp_info);
    if (getsockopt(r->connection->fd, IPPROTO_TCP, TCP_INFO, &ti, &len) == -1) {
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, NGX_INT32_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    switch (data) {
    case 0:
        value = ti.tcpi_rtt;
        break;

    case 1:
        value = ti.tcpi_rttvar;
        break;

    case 2:
        value = ti.tcpi_snd_cwnd;
        break;

    case 3:
        value = ti.tcpi_rcv_space;
        break;

    /* suppress warning */
    default:
        value = 0;
        break;
    }

    NGX_SAFE_SNPRINTF(&n, p, NGX_INT32_LEN, "%uD", NGX_SAFE_UINT32(value));
    ngx_safe_var_set(v, p, n);

    return NGX_OK;
}

#endif


static ngx_int_t
ngx_http_variable_content_length(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char  *p;
    size_t   len;

    if (r->headers_in.content_length) {
        ngx_safe_var_set(v, r->headers_in.content_length->value.data,
                         r->headers_in.content_length->value.len);

    } else if (r->reading_body) {
        v->not_found = 1;
        v->no_cacheable = 1;

    } else if (r->headers_in.content_length_n >= 0) {
        p = ngx_pnalloc(r->pool, NGX_OFF_T_LEN);
        if (p == NULL) {
            return NGX_ERROR;
        }

        NGX_SAFE_SNPRINTF(&len, p, NGX_OFF_T_LEN, "%O",
                          NGX_SAFE_OFF(r->headers_in.content_length_n));
        ngx_safe_var_set(v, p, len);

    } else if (r->headers_in.chunked) {
        v->not_found = 1;
        v->no_cacheable = 1;

    } else {
        v->not_found = 1;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_host(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    ngx_http_core_srv_conf_t  *cscf;

    if (r->headers_in.server.len) {
        ngx_safe_var_set(v, r->headers_in.server.data,
                         r->headers_in.server.len);

    } else {
        cscf = ngx_safe_http_core_srv_conf(r);

        ngx_safe_var_set(v, cscf->server_name.data, cscf->server_name.len);
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_binary_remote_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    struct sockaddr_in   *sin;
#if (NGX_HAVE_INET6)
    struct sockaddr_in6  *sin6;
#endif

    switch (ngx_safe_connection_sockaddr(r->connection)->sa_family) {

#if (NGX_HAVE_INET6)
    case AF_INET6:
        sin6 = ngx_safe_sockaddr_in6(ngx_safe_connection_sockaddr(r->connection));

        ngx_safe_var_set(v, sin6->sin6_addr.s6_addr,
                         sizeof(struct in6_addr));

        break;
#endif

#if (NGX_HAVE_UNIX_DOMAIN)
    case AF_UNIX:

        ngx_safe_var_set(v, r->connection->addr_text.data,
                         r->connection->addr_text.len);

        break;
#endif

    default: /* AF_INET */
        sin = ngx_safe_sockaddr_in(ngx_safe_connection_sockaddr(r->connection));

        ngx_safe_var_set(v, ngx_safe_sockaddr_in_bytes(sin), sizeof(in_addr_t));

        break;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_remote_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_safe_var_set(v, r->connection->addr_text.data,
                     r->connection->addr_text.len);

    return NGX_OK;
}


/* a port as its digits (none for 0), in len bytes made in pool */
static ngx_int_t
ngx_http_variable_port(ngx_pool_t *pool, ngx_http_variable_value_t *v,
    ngx_uint_t port)
{
    u_char  *p;
    size_t   len;

    p = ngx_pnalloc(pool, sizeof("65535") - 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    len = 0;

    if (port > 0 && port < 65536) {
        NGX_SAFE_SNPRINTF(&len, p, sizeof("65535") - 1, "%ui",
                          NGX_SAFE_UINT(port));
    }

    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_remote_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_port(r->pool, v,
                                  ngx_inet_get_port(ngx_safe_connection_sockaddr(r->connection)));
}


static ngx_int_t
ngx_http_variable_proxy_protocol_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t             *addr;
    ngx_proxy_protocol_t  *pp;

    pp = ngx_safe_connection_proxy_protocol(r->connection);
    if (pp == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    addr = ngx_http_proxy_protocol_str_at(pp, data);

    ngx_safe_var_set(v, addr->data, addr->len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_proxy_protocol_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_proxy_protocol_t  *pp;

    pp = ngx_safe_connection_proxy_protocol(r->connection);
    if (pp == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    return ngx_http_variable_port(r->pool, v,
                                  *ngx_http_proxy_protocol_port_at(pp, data));
}


static ngx_int_t
ngx_http_variable_proxy_protocol_tlv(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t *name = ngx_safe_http_variable_name(r, data);

    ngx_int_t  rc;
    ngx_str_t  tlv, value;

    /* name outlives tlv */
    ngx_safe_str_set(&tlv, name->data + sizeof("proxy_protocol_tlv_") - 1,
                     name->len - (sizeof("proxy_protocol_tlv_") - 1));

    rc = ngx_proxy_protocol_get_tlv(r->connection, &tlv, &value);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc == NGX_DECLINED) {
        v->not_found = 1;
        return NGX_OK;
    }

    ngx_safe_var_set(v, value.data, value.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_server_addr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char     *p;
    ngx_str_t   s;
    u_char      addr[NGX_SOCKADDR_STRLEN];

    /* addr outlives s */
    ngx_safe_str_set(&s, addr, NGX_SOCKADDR_STRLEN);

    if (ngx_connection_local_sockaddr(r->connection, &s, 0) != NGX_OK) {
        return NGX_ERROR;
    }

    p = ngx_pnalloc(r->pool, s.len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, addr, s.len);

    ngx_safe_var_set(v, p, s.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_server_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (ngx_connection_local_sockaddr(r->connection, NULL, 0) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_http_variable_port(r->pool, v,
                          ngx_inet_get_port(
                              ngx_safe_connection_local_sockaddr(r->connection)));
}


static ngx_int_t
ngx_http_variable_scheme(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
#if (NGX_HTTP_SSL)

    if (r->connection->ssl) {
        ngx_safe_var_set_text(v, "https");

        return NGX_OK;
    }

#endif

    ngx_safe_var_set_text(v, "http");

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_https(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
#if (NGX_HTTP_SSL)

    if (r->connection->ssl) {
        ngx_safe_var_set_text(v, "on");

        return NGX_OK;
    }

#endif

    /* ngx_http_variable_null_value */
    ngx_safe_var_set_text(v, "");

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_request_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_port(r->pool, v, r->port);
}


static ngx_int_t
ngx_http_variable_is_request_port(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->port == 0) {
        ngx_safe_var_set_text(v, "");
        return NGX_OK;
    }

    ngx_safe_var_set_text(v, ":");

    return NGX_OK;
}


static void
ngx_http_variable_set_args(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_safe_var_to_str(v, &r->args);
    r->valid_unparsed_uri = 0;
}


static ngx_int_t
ngx_http_variable_is_args(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->args.len == 0) {
        ngx_safe_var_set_text(v, "");
        return NGX_OK;
    }

    ngx_safe_var_set_text(v, "?");

    return NGX_OK;
}


/*
 * The location's root into path: NGX_DECLINED for the root as written, or
 * NGX_OK for the result of its variables, reserved bytes longer.
 * clcf->root_lengths and root_values are the script ngx_http_core_root
 * compiled, arrays of nginx's script codes.
 */
__unsafe static ngx_int_t
ngx_http_variable_root(ngx_http_request_t *r, ngx_http_core_loc_conf_t *clcf,
    ngx_str_t *path, size_t reserved)
{
    if (clcf->root_lengths == NULL) {
        *path = clcf->root;
        return NGX_DECLINED;
    }

    if (ngx_http_script_run(r, path, clcf->root_lengths->elts, reserved,
                            clcf->root_values->elts)
        == NULL)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_document_root(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_int_t                  rc;
    ngx_str_t                  path;
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_safe_http_core_loc_conf(r);

    rc = ngx_http_variable_root(r, clcf, &path, 0);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc == NGX_DECLINED) {
        ngx_safe_var_set(v, path.data, path.len);

    } else {
        if (ngx_get_full_name(r->pool, &ngx_safe_http_request_cycle(r)->prefix, &path)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        ngx_safe_var_set(v, path.data, path.len);
    }

    return NGX_OK;
}


/*
 * realpath(path, NULL) in both builds: nginx passed a NGX_MAX_PATH buffer
 * where it has one, and realpath writes a path of any length into it.
 */
static ngx_int_t
ngx_http_variable_realpath_root(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_int_t                  rc;
    u_char                    *p;
    char                      *__null_terminated _Owned _Nullable real;
    size_t                     len;
    ngx_str_t                  path;
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_safe_http_core_loc_conf(r);

    rc = ngx_http_variable_root(r, clcf, &path, 1);

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc == NGX_OK) {
        path.data[path.len - 1] = '\0';

        if (ngx_get_full_name(r->pool, &ngx_safe_http_request_cycle(r)->prefix, &path)
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    /* the root and the script's result both end in a NUL */
    real = realpath(ngx_safe_cstr(path.data), NULL);

    if (real == NULL) {
        NGX_SAFE_LOG(NGX_LOG_CRIT, ngx_safe_request_log(r), ngx_errno,
                     ngx_realpath_n " \"%s\" failed",
                     NGX_SAFE_CSTR(ngx_safe_cstr(path.data)));
        return NGX_ERROR;
    }

    len = strlen(real);

    p = ngx_pnalloc(r->pool, len);
    if (p == NULL) {
        free(real);
        return NGX_ERROR;
    }

    ngx_memcpy(p, __null_terminated_to_indexable(real), len);
    free(real);

    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_request_filename(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    size_t     root;
    ngx_str_t  path;

    if (ngx_http_map_uri_to_path(r, &path, &root, 0) == NULL) {
        return NGX_ERROR;
    }

    /* ngx_http_map_uri_to_path() allocates memory for terminating '\0' */

    ngx_safe_var_set(v, path.data, path.len - 1);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_server_name(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_core_srv_conf_t  *cscf;

    cscf = ngx_safe_http_core_srv_conf(r);

    ngx_safe_var_set(v, cscf->server_name.data, cscf->server_name.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_request_method(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->main->method_name.data) {
        ngx_safe_var_set(v, r->main->method_name.data,
                         r->main->method_name.len);

    } else {
        v->not_found = 1;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_remote_user(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_int_t  rc;

    rc = ngx_http_auth_basic_user(r);

    if (rc == NGX_DECLINED) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    ngx_safe_var_set(v, r->headers_in.user.data, r->headers_in.user.len);

    return NGX_OK;
}


/* an off_t as its digits, in bytes made in pool */
static ngx_int_t
ngx_http_variable_off(ngx_pool_t *pool, ngx_http_variable_value_t *v,
    off_t n)
{
    u_char  *p;
    size_t   len;

    p = ngx_pnalloc(pool, NGX_OFF_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    NGX_SAFE_SNPRINTF(&len, p, NGX_OFF_T_LEN, "%O", NGX_SAFE_OFF(n));
    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_bytes_sent(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_off(r->pool, v, r->connection->sent);
}


static ngx_int_t
ngx_http_variable_body_bytes_sent(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    off_t  sent;

    sent = r->connection->sent - r->header_size;

    if (sent < 0) {
        sent = 0;
    }

    return ngx_http_variable_off(r->pool, v, sent);
}


static ngx_int_t
ngx_http_variable_pipe(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->pipeline) {
        ngx_safe_var_set_text(v, "p");

    } else {
        ngx_safe_var_set_text(v, ".");
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_status(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char      *p;
    size_t       len;
    ngx_uint_t   status;

    p = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    if (r->err_status) {
        status = r->err_status;

    } else if (r->headers_out.status) {
        status = r->headers_out.status;

    } else if (r->http_version == NGX_HTTP_VERSION_9) {
        status = 9;

    } else {
        status = 0;
    }

    NGX_SAFE_SNPRINTF(&len, p, NGX_INT_T_LEN, "%03ui", NGX_SAFE_UINT(status));
    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_sent_content_type(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->headers_out.content_type.len) {
        ngx_safe_var_set(v, r->headers_out.content_type.data,
                         r->headers_out.content_type.len);

    } else {
        v->not_found = 1;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_sent_content_length(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->headers_out.content_length) {
        ngx_safe_var_set(v, r->headers_out.content_length->value.data,
                         r->headers_out.content_length->value.len);

        return NGX_OK;
    }

    if (r->headers_out.content_length_n >= 0) {
        return ngx_http_variable_off(r->pool, v,
                                     r->headers_out.content_length_n);
    }

    v->not_found = 1;

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_sent_location(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t  name;
    u_char     text[] = "sent_http_location";

    if (r->headers_out.location) {
        ngx_safe_var_set(v, r->headers_out.location->value.data,
                         r->headers_out.location->value.len);

        return NGX_OK;
    }

    /* text outlives name */
    ngx_safe_str_set(&name, text, sizeof(text) - 1);

    return ngx_http_variable_unknown_header(r, v, &name,
                                            &r->headers_out.headers.part,
                                            sizeof("sent_http_") - 1);
}


static ngx_int_t
ngx_http_variable_sent_last_modified(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char  *p;
    size_t   len;

    if (r->headers_out.last_modified) {
        ngx_safe_var_set(v, r->headers_out.last_modified->value.data,
                         r->headers_out.last_modified->value.len);

        return NGX_OK;
    }

    if (r->headers_out.last_modified_time >= 0) {
        len = sizeof("Mon, 28 Sep 1970 06:00:00 GMT") - 1;

        p = ngx_pnalloc(r->pool, len);
        if (p == NULL) {
            return NGX_ERROR;
        }

        len = ngx_http_time(p, r->headers_out.last_modified_time) - p;
        ngx_safe_var_set(v, p, len);

        return NGX_OK;
    }

    v->not_found = 1;

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_sent_connection(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->headers_out.status == NGX_HTTP_SWITCHING_PROTOCOLS) {
        ngx_safe_var_set_text(v, "upgrade");

    } else if (r->keepalive) {
        ngx_safe_var_set_text(v, "keep-alive");

    } else {
        ngx_safe_var_set_text(v, "close");
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_sent_keep_alive(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                    *p;
    size_t                     len;
    ngx_http_core_loc_conf_t  *clcf;

    if (r->keepalive) {
        clcf = ngx_safe_http_core_loc_conf(r);

        if (clcf->keepalive_header) {

            p = ngx_pnalloc(r->pool, sizeof("timeout=") - 1 + NGX_TIME_T_LEN);
            if (p == NULL) {
                return NGX_ERROR;
            }

            NGX_SAFE_SNPRINTF(&len, p, sizeof("timeout=") - 1 + NGX_TIME_T_LEN,
                              "timeout=%T",
                              NGX_SAFE_TIME(clcf->keepalive_header));
            ngx_safe_var_set(v, p, len);

            return NGX_OK;
        }
    }

    v->not_found = 1;

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_sent_transfer_encoding(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->chunked) {
        ngx_safe_var_set_text(v, "chunked");

    } else {
        v->not_found = 1;
    }

    return NGX_OK;
}


static void
ngx_http_variable_set_limit_rate(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ssize_t    s;
    ngx_str_t  val;

    ngx_safe_var_to_str(v, &val);

    s = ngx_parse_size(&val);

    if (s == NGX_ERROR) {
        NGX_SAFE_LOG(NGX_LOG_ERR, ngx_safe_request_log(r), 0,
                     "invalid $limit_rate \"%V\"", NGX_SAFE_STR(&val));
        return;
    }

    r->limit_rate = s;
    r->limit_rate_set = 1;
}


static ngx_int_t
ngx_http_variable_request_completion(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->request_complete) {
        ngx_safe_var_set_text(v, "OK");

        return NGX_OK;
    }

    ngx_safe_var_set_text(v, "");

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_request_body(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char       *p, *start;
    size_t        len;
    ngx_buf_t    *buf;
    ngx_chain_t  *cl;

    if (r->request_body == NULL
        || r->request_body->bufs == NULL
        || r->request_body->temp_file)
    {
        v->not_found = 1;

        return NGX_OK;
    }

    cl = r->request_body->bufs;
    buf = cl->buf;

    if (buf == NULL) {
        v->not_found = 1;

        return NGX_OK;
    }

    if (cl->next == NULL) {
        ngx_safe_var_set(v, buf->pos, buf->last - buf->pos);

        return NGX_OK;
    }

    len = 0;

    for (cl = r->request_body->bufs; cl; cl = cl->next) {
        buf = cl->buf;

        if (buf) {
            len += buf->last - buf->pos;
        }
    }

    start = ngx_pnalloc(r->pool, len);
    if (start == NULL) {
        return NGX_ERROR;
    }

    p = start;

    for (cl = r->request_body->bufs; cl; cl = cl->next) {
        buf = cl->buf;

        if (buf) {
            p = ngx_safe_cpymem(p, buf->pos, buf->last - buf->pos);
        }
    }

    ngx_safe_var_set(v, start, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_request_body_file(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    if (r->request_body == NULL || r->request_body->temp_file == NULL) {
        v->not_found = 1;

        return NGX_OK;
    }

    ngx_safe_var_set(v, r->request_body->temp_file->file.name.data,
                     r->request_body->temp_file->file.name.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_request_length(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_off(r->pool, v, r->request_length);
}


/* ms milliseconds as seconds with three decimals, in bytes made in pool */
static ngx_int_t
ngx_http_variable_msec_value(ngx_pool_t *pool, ngx_http_variable_value_t *v,
    time_t sec, ngx_msec_t msec)
{
    u_char  *p;
    size_t   len;

    p = ngx_pnalloc(pool, NGX_TIME_T_LEN + 4);
    if (p == NULL) {
        return NGX_ERROR;
    }

    NGX_SAFE_SNPRINTF(&len, p, NGX_TIME_T_LEN + 4, "%T.%03M",
                      NGX_SAFE_TIME(sec), NGX_SAFE_MSEC(msec));
    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_request_time(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_time_t       tp;
    ngx_msec_int_t   ms;

    tp = ngx_safe_timeofday();

    ms = (ngx_msec_int_t)
             ((tp.sec - r->start_sec) * 1000 + (tp.msec - r->start_msec));
    ms = ngx_max(ms, 0);

    return ngx_http_variable_msec_value(r->pool, v, (time_t) ms / 1000,
                                        ms % 1000);
}


static ngx_int_t
ngx_http_variable_request_id(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char    *id;
    u_char     n[8], random_bytes[16];
    uint64_t   h;

    /* one per thread: nginx's events run on one */
    static _Thread_local uint64_t  counter, key[2];

    id = ngx_pnalloc(r->pool, 32);
    if (id == NULL) {
        return NGX_ERROR;
    }

    if (counter == 0) {
#if (NGX_OPENSSL)
        if (RAND_bytes((u_char *) key, 16) != 1)
#endif
        {
            key[0] = ((uint64_t) ngx_safe_random() << 32)
                     | (uint32_t) ngx_safe_random();
            key[1] = ((uint64_t) ngx_safe_random() << 32)
                     | (uint32_t) ngx_safe_random();
            key[0] ^= (uint64_t) ngx_safe_pid() << 16;
            key[1] ^= (uint64_t) ngx_safe_timeofday().sec;
        }
    }

    /* the counter's and the hashes' bytes in memory order, as nginx's casts */
    counter++;
    ngx_memcpy(n, &counter, 8);
    h = ngx_siphash(key[0], key[1], n, 8);
    ngx_memcpy(random_bytes, &h, 8);

    counter++;
    ngx_memcpy(n, &counter, 8);
    h = ngx_siphash(key[0], key[1], n, 8);
    ngx_memcpy(random_bytes + 8, &h, 8);

    ngx_hex_dump(id, random_bytes, 16);

    ngx_safe_var_set(v, id, 32);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_connection(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char  *p;
    size_t   len;

    p = ngx_pnalloc(r->pool, NGX_ATOMIC_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    /* %ui: the number is an ngx_atomic_uint_t, which ngx_uint_t holds */
    NGX_SAFE_SNPRINTF(&len, p, NGX_ATOMIC_T_LEN, "%ui",
                      NGX_SAFE_UINT(r->connection->number));
    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_connection_requests(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char  *p;
    size_t   len;

    p = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    NGX_SAFE_SNPRINTF(&len, p, NGX_INT_T_LEN, "%ui",
                      NGX_SAFE_UINT(r->connection->requests));
    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_connection_time(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_msec_int_t   ms;

    ms = ngx_safe_current_msec() - r->connection->start_time;
    ms = ngx_max(ms, 0);

    return ngx_http_variable_msec_value(r->pool, v, (time_t) ms / 1000,
                                        ms % 1000);
}


static ngx_int_t
ngx_http_variable_nginx_version(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_safe_var_set_text(v, NGINX_VERSION);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_hostname(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_cycle_t  *cycle;

    cycle = ngx_safe_http_request_cycle(r);

    ngx_safe_var_set(v, cycle->hostname.data, cycle->hostname.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_pid(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char  *p;
    size_t   len;

    p = ngx_pnalloc(r->pool, NGX_INT64_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    NGX_SAFE_SNPRINTF(&len, p, NGX_INT64_LEN, "%P", NGX_SAFE_PID(ngx_safe_pid()));
    ngx_safe_var_set(v, p, len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_msec(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_time_t  tp;

    tp = ngx_safe_timeofday();

    return ngx_http_variable_msec_value(r->pool, v, tp.sec, tp.msec);
}


/* a copy of a cached time string, which the next time update rewrites */
static ngx_int_t
ngx_http_variable_time_copy(ngx_pool_t *pool, ngx_http_variable_value_t *v,
    ngx_str_t t)
{
    u_char  *p;

    p = ngx_pnalloc(pool, t.len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, t.data, t.len);

    ngx_safe_var_set(v, p, t.len);

    return NGX_OK;
}


static ngx_int_t
ngx_http_variable_time_iso8601(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_time_copy(r->pool, v,
                                       ngx_safe_cached_http_log_iso8601());
}


static ngx_int_t
ngx_http_variable_time_local(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_variable_time_copy(r->pool, v,
                                       ngx_safe_cached_http_log_time());
}


/*
 * A value of a map: the values are blocks of the configuration, which
 * outlives r, so the result is tied to r.
 */
__unsafe static void *_Nullable
ngx_http_map_value(ngx_http_request_t *r, void *_Nullable value)
{
    return value;
}


void *
ngx_http_map_find(ngx_http_request_t *r, ngx_http_map_t *map, ngx_str_t *match)
{
    void        *_Nullable __single value;
    u_char      *low;
    size_t       len;
    ngx_uint_t   key;

    len = match->len;

    if (len == 0) {
        /* ngx_hash_strlow's key of no bytes is 0, and no regex is tried */
        return ngx_http_map_value(r, ngx_hash_find_combined(&map->hash, 0,
                                                            NULL, 0));
    }

    low = ngx_pnalloc(r->pool, len);
    if (low == NULL) {
        return NULL;
    }

    key = ngx_hash_strlow(low, match->data, len);

    value = ngx_hash_find_combined(&map->hash, key, low, len);
    if (value) {
        return ngx_http_map_value(r, value);
    }

#if (NGX_PCRE)

    if (len && map->nregex) {
        ngx_int_t              n;
        ngx_uint_t             i;
        ngx_http_map_regex_t  *reg;

        reg = map->regex;

        for (i = 0; i < map->nregex; i++) {

            n = ngx_http_regex_exec(r, reg[i].regex, match);

            if (n == NGX_OK) {
                return reg[i].value;
            }

            if (n == NGX_DECLINED) {
                continue;
            }

            /* NGX_ERROR */

            return NULL;
        }
    }

#endif

    return NULL;
}


#if (NGX_PCRE)

static ngx_int_t
ngx_http_variable_not_found(ngx_http_request_t *r, ngx_http_variable_value_t *v,
    uintptr_t data)
{
    v->not_found = 1;
    return NGX_OK;
}


ngx_http_regex_t *
ngx_http_regex_compile(ngx_conf_t *cf, ngx_regex_compile_t *rc)
{
    u_char                     *p;
    size_t                      size;
    ngx_str_t                   name;
    ngx_uint_t                  i, n;
    ngx_http_variable_t        *v;
    ngx_http_regex_t           *re;
    ngx_http_regex_variable_t  *rv;
    ngx_http_core_main_conf_t  *cmcf;

    rc->pool = cf->pool;

    if (ngx_regex_compile(rc) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%V", &rc->err);
        return NULL;
    }

    re = ngx_pcalloc(cf->pool, sizeof(ngx_http_regex_t));
    if (re == NULL) {
        return NULL;
    }

    re->regex = rc->regex;
    re->ncaptures = rc->captures;
    re->name = rc->pattern;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    cmcf->ncaptures = ngx_max(cmcf->ncaptures, re->ncaptures);

    n = (ngx_uint_t) rc->named_captures;

    if (n == 0) {
        return re;
    }

    rv = ngx_palloc(rc->pool, n * sizeof(ngx_http_regex_variable_t));
    if (rv == NULL) {
        return NULL;
    }

    re->variables = rv;
    re->nvariables = n;

    size = rc->name_size;
    p = rc->names;

    for (i = 0; i < n; i++) {
        rv[i].capture = 2 * ((p[0] << 8) + p[1]);

        name.data = &p[2];
        name.len = ngx_strlen(name.data);

        v = ngx_http_add_variable(cf, &name, NGX_HTTP_VAR_CHANGEABLE);
        if (v == NULL) {
            return NULL;
        }

        rv[i].index = ngx_http_get_variable_index(cf, &name);
        if (rv[i].index == NGX_ERROR) {
            return NULL;
        }

        v->get_handler = ngx_http_variable_not_found;

        p += size;
    }

    return re;
}


ngx_int_t
ngx_http_regex_exec(ngx_http_request_t *r, ngx_http_regex_t *re, ngx_str_t *s)
{
    ngx_int_t                   rc, index;
    ngx_uint_t                  i, n, len;
    ngx_http_variable_value_t  *vv;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);

    if (re->ncaptures) {
        len = cmcf->ncaptures;

        if (r->captures == NULL || r->realloc_captures) {
            r->realloc_captures = 0;
            r->ncaptures = 0;

            r->captures = ngx_palloc(r->pool, len * sizeof(int));
            if (r->captures == NULL) {
                return NGX_ERROR;
            }
        }

    } else {
        len = 0;
    }

    rc = ngx_regex_exec(re->regex, s, r->captures, len);

    if (rc == NGX_REGEX_NO_MATCHED) {
        return NGX_DECLINED;
    }

    if (rc < 0) {
        ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                      ngx_regex_exec_n " failed: %i on \"%V\" using \"%V\"",
                      rc, s, &re->name);
        return NGX_ERROR;
    }

    for (i = 0; i < re->nvariables; i++) {

        n = re->variables[i].capture;
        index = re->variables[i].index;
        vv = &r->variables[index];

        vv->len = r->captures[n + 1] - r->captures[n];
        vv->valid = 1;
        vv->no_cacheable = 0;
        vv->not_found = 0;
        vv->data = &s->data[r->captures[n]];

#if (NGX_DEBUG)
        {
        ngx_http_variable_t  *v;

        v = cmcf->variables.elts;

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http regex set $%V to \"%v\"", &v[index].name, vv);
        }
#endif
    }

    r->ncaptures = rc * 2;
    r->captures_data = s->data;

    return NGX_OK;
}

#endif


ngx_int_t
ngx_http_variables_add_core_vars(ngx_conf_t *cf)
{
    ngx_uint_t                  i;
    ngx_str_t                   name;
    const ngx_http_variable_t  *cv;
    ngx_http_variable_t        *v;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_safe_http_core_main_conf_cf(cf);

    if (ngx_http_variables_keys_init(cf, cmcf) != NGX_OK) {
        return NGX_ERROR;
    }

    if (ngx_http_variable_array_init(&cmcf->prefix_variables, cf->pool, 8)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    for (i = 0; ngx_http_core_variables[i].name.len; i++) {
        cv = &ngx_http_core_variables[i];
        name = cv->name;

        v = ngx_http_add_variable(cf, &name, cv->flags);
        if (v == NULL) {
            return NGX_ERROR;
        }

        *v = *cv;
    }

    return NGX_OK;
}


/*
 * variables_hash from the n keys. ngx_hash_init_t holds pointers and a
 * function of nginx's, which checked code cannot set.
 */
__unsafe static ngx_int_t
ngx_http_variables_hash_init(ngx_conf_t *cf, ngx_http_core_main_conf_t *cmcf,
    ngx_hash_key_t *__counted_by(n) key, ngx_uint_t n)
{
    ngx_hash_init_t  hash;

    hash.hash = &cmcf->variables_hash;
    hash.key = ngx_hash_key;
    hash.max_size = cmcf->variables_hash_max_size;
    hash.bucket_size = cmcf->variables_hash_bucket_size;
    hash.name = "variables_hash";
    hash.pool = cf->pool;
    hash.temp_pool = NULL;

    return ngx_hash_init(&hash, key, n);
}


ngx_int_t
ngx_http_variables_init_vars(ngx_conf_t *cf)
{
    size_t                      len;
    ngx_uint_t                  i, n;
    ngx_hash_key_t             *key, *k;
    ngx_http_variable_t        *v, *av, *pv;
    ngx_hash_keys_arrays_t     *keys;
    ngx_http_core_main_conf_t  *cmcf;

    /* set the handlers for the indexed http variables */

    cmcf = ngx_safe_http_core_main_conf_cf(cf);

    keys = cmcf->variables_keys;
    if (keys == NULL) {
        return NGX_ERROR;
    }

    /* empty when no variable is indexed (the array is made by the first
       ngx_http_get_variable_index) */
    v = ngx_http_variable_array_elts(&cmcf->variables);
    pv = ngx_http_variable_array_elts(&cmcf->prefix_variables);
    key = ngx_http_hash_key_array_elts(&keys->keys);

    for (i = 0; i < cmcf->variables.nelts; i++) {

        for (n = 0; n < keys->keys.nelts; n++) {

            av = ngx_http_variable_key_value(&key[n]);
            if (av == NULL) {
                continue;
            }

            if (v[i].name.len == key[n].key.len
                && ngx_memcmp(v[i].name.data, key[n].key.data, v[i].name.len)
                   == 0)
            {
                ngx_safe_http_variable_copy_get(&v[i], av);
                v[i].data = av->data;

                av->flags |= NGX_HTTP_VAR_INDEXED;
                v[i].flags = av->flags;

                av->index = i;

                if (!ngx_safe_http_variable_has_get(av)
                    || (av->flags & NGX_HTTP_VAR_WEAK))
                {
                    break;
                }

                goto next;
            }
        }

        len = 0;
        av = NULL;

        for (n = 0; n < cmcf->prefix_variables.nelts; n++) {
            if (v[i].name.len >= pv[n].name.len && v[i].name.len > len
                && ngx_memcmp(v[i].name.data, pv[n].name.data, pv[n].name.len)
                   == 0)
            {
                av = &pv[n];
                len = pv[n].name.len;
            }
        }

        if (av) {
            /* the prefix handler is passed the name (ngx_safe_types.h) */
            ngx_safe_http_variable_copy_get(&v[i], av);
            v[i].data = (uintptr_t) &v[i].name;
            v[i].flags = av->flags;

            goto next;
        }

        if (!ngx_safe_http_variable_has_get(&v[i])) {
            NGX_SAFE_LOG(NGX_LOG_EMERG, cf->log, 0,
                         "unknown \"%V\" variable", NGX_SAFE_STR(&v[i].name));

            return NGX_ERROR;
        }

    next:
        continue;
    }


    for (n = 0; n < keys->keys.nelts; n++) {
        av = ngx_http_variable_key_value(&key[n]);

        if (av && (av->flags & NGX_HTTP_VAR_NOHASH)) {
            /* ngx_hash_init skips a key with no data; the len goes with it */
            k = &key[n];
            k->key.len = 0;
            k->key.data = NULL;
        }
    }


    if (ngx_http_variables_hash_init(cf, cmcf, key, keys->keys.nelts)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    cmcf->variables_keys = NULL;

    return NGX_OK;
}
