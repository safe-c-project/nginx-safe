/* Types file for what ngx_http_mp4_module.c uses of nginx's http headers (core ones: ngx_core.h).
   nginx's headers stay unchanged; this restates the structs and functions the module
   touches, with the bounds and nullability nginx's code keeps but does not write down. */
/* nginx's own http headers include <ngx_http.h> again while it is being read; those
   nested includes pass straight through, and only the outermost one restates. */
#ifdef NGX_HTTP_SAFE_C_TYPES
#include_next <ngx_http.h>
#else
#define NGX_HTTP_SAFE_C_TYPES
#include_next <ngx_http.h>
#pragma clang safe_c types

/* from ngx_http_request.h: a header the request has not got (or the response not set) is
   null, as are the parts of a body not read yet */
typedef struct {
    ngx_list_t                        headers;
    ngx_uint_t                        count;

    ngx_table_elt_t                  *_Nullable host;
    ngx_table_elt_t                  *_Nullable connection;
    ngx_table_elt_t                  *_Nullable if_modified_since;
    ngx_table_elt_t                  *_Nullable if_unmodified_since;
    ngx_table_elt_t                  *_Nullable if_match;
    ngx_table_elt_t                  *_Nullable if_none_match;
    ngx_table_elt_t                  *_Nullable user_agent;
    ngx_table_elt_t                  *_Nullable referer;
    ngx_table_elt_t                  *_Nullable content_length;
    ngx_table_elt_t                  *_Nullable content_range;
    ngx_table_elt_t                  *_Nullable content_type;

    ngx_table_elt_t                  *_Nullable range;
    ngx_table_elt_t                  *_Nullable if_range;

    ngx_table_elt_t                  *_Nullable transfer_encoding;
    ngx_table_elt_t                  *_Nullable te;
    ngx_table_elt_t                  *_Nullable expect;
    ngx_table_elt_t                  *_Nullable upgrade;

#if (NGX_HTTP_GZIP || NGX_HTTP_HEADERS)
    ngx_table_elt_t                  *_Nullable accept_encoding;
    ngx_table_elt_t                  *_Nullable via;
#endif

    ngx_table_elt_t                  *_Nullable authorization;
    ngx_table_elt_t                  *_Nullable proxy_authorization;

    ngx_table_elt_t                  *_Nullable keep_alive;

#if (NGX_HTTP_X_FORWARDED_FOR)
    ngx_table_elt_t                  *_Nullable x_forwarded_for;
#endif

#if (NGX_HTTP_REALIP)
    ngx_table_elt_t                  *_Nullable x_real_ip;
#endif

#if (NGX_HTTP_HEADERS)
    ngx_table_elt_t                  *_Nullable accept;
    ngx_table_elt_t                  *_Nullable accept_language;
#endif

#if (NGX_HTTP_DAV)
    ngx_table_elt_t                  *_Nullable depth;
    ngx_table_elt_t                  *_Nullable destination;
    ngx_table_elt_t                  *_Nullable overwrite;
    ngx_table_elt_t                  *_Nullable date;
#endif

    ngx_table_elt_t                  *_Nullable cookie;

    ngx_str_t                         user;
    ngx_str_t                         passwd;

    ngx_str_t                         server;
    off_t                             content_length_n;
    time_t                            keep_alive_n;

    unsigned                          connection_type:2;
    unsigned                          chunked:1;
    unsigned                          multi:1;
    unsigned                          multi_linked:1;
    unsigned                          msie:1;
    unsigned                          msie6:1;
    unsigned                          opera:1;
    unsigned                          gecko:1;
    unsigned                          chrome:1;
    unsigned                          safari:1;
    unsigned                          konqueror:1;
} ngx_http_headers_in_t;

typedef struct {
    ngx_list_t                        headers;
    ngx_list_t                        trailers;

    ngx_uint_t                        status;
    ngx_str_t                         status_line;

    ngx_table_elt_t                  *_Nullable server;
    ngx_table_elt_t                  *_Nullable date;
    ngx_table_elt_t                  *_Nullable content_length;
    ngx_table_elt_t                  *_Nullable content_encoding;
    ngx_table_elt_t                  *_Nullable location;
    ngx_table_elt_t                  *_Nullable refresh;
    ngx_table_elt_t                  *_Nullable last_modified;
    ngx_table_elt_t                  *_Nullable content_range;
    ngx_table_elt_t                  *_Nullable accept_ranges;
    ngx_table_elt_t                  *_Nullable www_authenticate;
    ngx_table_elt_t                  *_Nullable proxy_authenticate;
    ngx_table_elt_t                  *_Nullable expires;
    ngx_table_elt_t                  *_Nullable etag;

    ngx_table_elt_t                  *_Nullable cache_control;
    ngx_table_elt_t                  *_Nullable link;

    ngx_str_t                        *_Nullable override_charset;

    size_t                            content_type_len;
    ngx_str_t                         content_type;
    ngx_str_t                         charset;
    u_char                           *_Nullable content_type_lowcase;
    ngx_uint_t                        content_type_hash;

    off_t                             content_length_n;
    off_t                             content_offset;
    time_t                            date_time;
    time_t                            last_modified_time;
} ngx_http_headers_out_t;

typedef struct {
    ngx_temp_file_t                  *_Nullable temp_file;
    ngx_chain_t                      *_Nullable bufs;
    ngx_buf_t                        *_Nullable buf;
    off_t                             rest;
    off_t                             received;
    ngx_chain_t                      *_Nullable free;
    ngx_chain_t                      *_Nullable busy;
    ngx_http_chunked_t               *_Nullable chunked;
    ngx_http_client_body_handler_pt   post_handler;
    unsigned                          filter_need_buffering:1;
    unsigned                          last_sent:1;
    unsigned                          last_saved:1;
} ngx_http_request_body_t;

/* from ngx_http_core_module.h: variables_keys is null once ngx_http_variables_init_vars
   has built variables_hash from it, and ports once the listen sockets are made */

typedef struct {
    ngx_array_t                servers;         /* ngx_http_core_srv_conf_t */

    ngx_http_phase_engine_t    phase_engine;

    ngx_hash_t                 headers_in_hash;

    ngx_hash_t                 variables_hash;

    ngx_array_t                variables;         /* ngx_http_variable_t */
    ngx_array_t                prefix_variables;  /* ngx_http_variable_t */
    ngx_uint_t                 ncaptures;

    ngx_uint_t                 server_names_hash_max_size;
    ngx_uint_t                 server_names_hash_bucket_size;

    ngx_uint_t                 variables_hash_max_size;
    ngx_uint_t                 variables_hash_bucket_size;

    ngx_hash_keys_arrays_t    *_Nullable variables_keys;

    ngx_array_t               *_Nullable ports;

    ngx_http_phase_t           phases[NGX_HTTP_LOG_PHASE + 1];
} ngx_http_core_main_conf_t;


/* from ngx_http_request.h: pool is the request's pool, the one its _In_pool fields point into */
struct ngx_http_request_s {
    uint32_t                          signature;         /* "HTTP" */

    ngx_connection_t                 *connection;

    void                            **ctx;
    void                            **main_conf;
    void                            **srv_conf;
    void                            **loc_conf;

    ngx_http_event_handler_pt         read_event_handler;
    ngx_http_event_handler_pt         write_event_handler;

#if (NGX_HTTP_CACHE)
    ngx_http_cache_t                 *cache;
#endif

    ngx_http_upstream_t              *upstream;
    ngx_array_t                      *upstream_states;
                                         /* of ngx_http_upstream_state_t */

    ngx_pool_t                       *_In_pool pool;
    ngx_buf_t                        *header_in;

    ngx_http_headers_in_t             headers_in;
    ngx_http_headers_out_t            headers_out;

    ngx_http_request_body_t          *_Nullable request_body;

    time_t                            lingering_time;
    time_t                            start_sec;
    ngx_msec_t                        start_msec;

    ngx_uint_t                        method;
    ngx_uint_t                        http_version;

    ngx_str_t                         request_line;
    ngx_str_t                         uri;
    ngx_str_t                         args;
    ngx_str_t                         exten;
    ngx_str_t                         unparsed_uri;

    ngx_str_t                         method_name;
    ngx_str_t                         http_protocol;
    ngx_str_t                         schema;

    ngx_chain_t                      *out;
    ngx_http_request_t               *main;
    ngx_http_request_t               *parent;
    ngx_http_postponed_request_t     *postponed;
    ngx_http_post_subrequest_t       *post_subrequest;
    ngx_http_posted_request_t        *posted_requests;

    ngx_int_t                         phase_handler;
    ngx_http_handler_pt               content_handler;
    ngx_uint_t                        access_code;

    ngx_http_variable_value_t        *variables;

#if (NGX_PCRE)
    ngx_uint_t                        ncaptures;
    int                              *captures;
    u_char                           *captures_data;
#endif

    size_t                            limit_rate;
    size_t                            limit_rate_after;

    /* used to learn the Apache compatible response length without a header */
    size_t                            header_size;

    off_t                             request_length;

    ngx_uint_t                        err_status;

    ngx_http_connection_t            *http_connection;
    ngx_http_v2_stream_t             *stream;
    ngx_http_v3_parse_t              *v3_parse;

    ngx_http_log_handler_pt           log_handler;

    ngx_http_cleanup_t               *cleanup;

    in_port_t                         port;

    unsigned                          count:16;
    unsigned                          subrequests:8;
    unsigned                          blocked:8;

    unsigned                          aio:1;

    unsigned                          http_state:4;

    /* URI with "/." and on Win32 with "//" */
    unsigned                          complex_uri:1;

    /* URI with "%" */
    unsigned                          quoted_uri:1;

    /* URI with "+" */
    unsigned                          plus_in_uri:1;

    /* URI with empty path */
    unsigned                          empty_path_in_uri:1;

    unsigned                          invalid_header:1;

    unsigned                          add_uri_to_alias:1;
    unsigned                          valid_location:1;
    unsigned                          valid_unparsed_uri:1;
    unsigned                          uri_changed:1;
    unsigned                          uri_changes:4;

    unsigned                          request_body_in_single_buf:1;
    unsigned                          request_body_in_file_only:1;
    unsigned                          request_body_in_persistent_file:1;
    unsigned                          request_body_in_clean_file:1;
    unsigned                          request_body_file_group_access:1;
    unsigned                          request_body_file_log_level:3;
    unsigned                          request_body_no_buffering:1;

    unsigned                          subrequest_in_memory:1;
    unsigned                          waited:1;

#if (NGX_HTTP_CACHE)
    unsigned                          cached:1;
#endif

#if (NGX_HTTP_GZIP)
    unsigned                          gzip_tested:1;
    unsigned                          gzip_ok:1;
    unsigned                          gzip_vary:1;
#endif

#if (NGX_PCRE)
    unsigned                          realloc_captures:1;
#endif

    unsigned                          proxy:1;
    unsigned                          bypass_cache:1;
    unsigned                          no_cache:1;

    /*
     * instead of using the request context data in
     * ngx_http_limit_conn_module and ngx_http_limit_req_module
     * we use the bit fields in the request structure
     */
    unsigned                          limit_conn_status:2;
    unsigned                          limit_req_status:3;

    unsigned                          limit_rate_set:1;
    unsigned                          limit_rate_after_set:1;

#if 0
    unsigned                          cacheable:1;
#endif

    unsigned                          pipeline:1;
    unsigned                          chunked:1;
    unsigned                          header_only:1;
    unsigned                          expect_trailers:1;
    unsigned                          keepalive:1;
    unsigned                          lingering_close:1;
    unsigned                          discard_body:1;
    unsigned                          reading_body:1;
    unsigned                          internal:1;
    unsigned                          error_page:1;
    unsigned                          filter_finalize:1;
    unsigned                          post_action:1;
    unsigned                          request_complete:1;
    unsigned                          request_output:1;
    unsigned                          header_sent:1;
    unsigned                          response_sent:1;
    unsigned                          expect_tested:1;
    unsigned                          root_tested:1;
    unsigned                          done:1;
    unsigned                          logged:1;
    unsigned                          terminated:1;

    unsigned                          buffered:4;

    unsigned                          main_filter_need_in_memory:1;
    unsigned                          filter_need_in_memory:1;
    unsigned                          filter_need_temporary:1;
    unsigned                          preserve_body:1;
    unsigned                          allow_ranges:1;
    unsigned                          subrequest_ranges:1;
    unsigned                          single_range:1;
    unsigned                          disable_not_modified:1;
    unsigned                          stat_reading:1;
    unsigned                          stat_writing:1;
    unsigned                          stat_processing:1;

    unsigned                          background:1;
    unsigned                          health_check:1;

    /* used to parse HTTP headers */

    ngx_uint_t                        state;

    ngx_uint_t                        header_hash;
    ngx_uint_t                        lowcase_index;
    u_char                            lowcase_header[NGX_HTTP_LC_HEADER_LEN];

    u_char                           *header_name_start;
    u_char                           *header_name_end;
    u_char                           *header_start;
    u_char                           *header_end;

    /*
     * a memory that can be reused after parsing a request line
     * via ngx_http_ephemeral_t
     */

    u_char                           *uri_start;
    u_char                           *uri_end;
    u_char                           *uri_ext;
    u_char                           *args_start;
    u_char                           *request_start;
    u_char                           *request_end;
    u_char                           *method_end;
    u_char                           *schema_start;
    u_char                           *schema_end;
    u_char                           *host_start;
    u_char                           *host_end;

    unsigned                          http_minor:16;
    unsigned                          http_major:16;
};

/* as nginx declares them: they free nothing and keep no pointer the module passes */
ngx_int_t ngx_http_discard_request_body(ngx_http_request_t *r);
/* the handler's calls, as nginx declares them: they free nothing the module
   passes; what they keep (the output chain, the open file) is pool memory of r */
ngx_int_t ngx_http_arg(ngx_http_request_t *r, u_char *__counted_by(len) name, size_t len,
    ngx_str_t *value);
ngx_int_t ngx_http_set_disable_symlinks(ngx_http_request_t *r,
    ngx_http_core_loc_conf_t *clcf, ngx_str_t *path, ngx_open_file_info_t *of);
ngx_int_t ngx_http_set_etag(ngx_http_request_t *r);
ngx_int_t ngx_http_set_content_type(ngx_http_request_t *r);
ngx_int_t ngx_http_send_header(ngx_http_request_t *r);
ngx_int_t ngx_http_output_filter(ngx_http_request_t *r, ngx_chain_t *chain);

/* from ngx_http_variables.h: null on an error, or for a variable that is not
   found; ngx_http_get_variable's prefix handlers keep no pointer to name */
ngx_http_variable_t *_Nullable ngx_http_add_variable(ngx_conf_t *cf, ngx_str_t *name,
    ngx_uint_t flags);
ngx_http_variable_value_t *_Nullable ngx_http_get_indexed_variable(ngx_http_request_t *r,
    ngx_uint_t index);
ngx_http_variable_value_t *_Nullable ngx_http_get_flushed_variable(ngx_http_request_t *r,
    ngx_uint_t index);
ngx_http_variable_value_t *_Nullable ngx_http_get_variable(ngx_http_request_t *r,
    ngx_str_t *name, ngx_uint_t key);
void *_Nullable ngx_http_map_find(ngx_http_request_t *r, ngx_http_map_t *map,
    ngx_str_t *match);
/* null when no header holds the cookie; value points into a header */
ngx_table_elt_t *_Nullable ngx_http_parse_cookie_lines(ngx_http_request_t *r,
    ngx_table_elt_t *_Nullable headers, ngx_str_t *name, ngx_str_t *value);

/* name->data is set to a block of r->pool, and the result is null or points into it */
u_char *_Nullable ngx_http_map_uri_to_path(ngx_http_request_t *r, ngx_str_t *name,
    size_t *root_length, size_t reserved);


/* fills r->headers_in.user and passwd from the Authorization header */
ngx_int_t ngx_http_auth_basic_user(ngx_http_request_t *r);

#endif
