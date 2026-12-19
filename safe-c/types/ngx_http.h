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

    ngx_table_elt_t                  *_Nullable _In_pool host;
    ngx_table_elt_t                  *_Nullable _In_pool connection;
    ngx_table_elt_t                  *_Nullable _In_pool if_modified_since;
    ngx_table_elt_t                  *_Nullable _In_pool if_unmodified_since;
    ngx_table_elt_t                  *_Nullable _In_pool if_match;
    ngx_table_elt_t                  *_Nullable _In_pool if_none_match;
    ngx_table_elt_t                  *_Nullable _In_pool user_agent;
    ngx_table_elt_t                  *_Nullable _In_pool referer;
    ngx_table_elt_t                  *_Nullable _In_pool content_length;
    ngx_table_elt_t                  *_Nullable _In_pool content_range;
    ngx_table_elt_t                  *_Nullable _In_pool content_type;

    ngx_table_elt_t                  *_Nullable _In_pool range;
    ngx_table_elt_t                  *_Nullable _In_pool if_range;

    ngx_table_elt_t                  *_Nullable _In_pool transfer_encoding;
    ngx_table_elt_t                  *_Nullable _In_pool te;
    ngx_table_elt_t                  *_Nullable _In_pool expect;
    ngx_table_elt_t                  *_Nullable _In_pool upgrade;

#if (NGX_HTTP_GZIP || NGX_HTTP_HEADERS)
    ngx_table_elt_t                  *_Nullable _In_pool accept_encoding;
    ngx_table_elt_t                  *_Nullable _In_pool via;
#endif

    ngx_table_elt_t                  *_Nullable _In_pool authorization;
    ngx_table_elt_t                  *_Nullable _In_pool proxy_authorization;

    ngx_table_elt_t                  *_Nullable _In_pool keep_alive;

#if (NGX_HTTP_X_FORWARDED_FOR)
    ngx_table_elt_t                  *_Nullable _In_pool x_forwarded_for;
#endif

#if (NGX_HTTP_REALIP)
    ngx_table_elt_t                  *_Nullable _In_pool x_real_ip;
#endif

#if (NGX_HTTP_HEADERS)
    ngx_table_elt_t                  *_Nullable _In_pool accept;
    ngx_table_elt_t                  *_Nullable _In_pool accept_language;
#endif

#if (NGX_HTTP_DAV)
    ngx_table_elt_t                  *_Nullable _In_pool depth;
    ngx_table_elt_t                  *_Nullable _In_pool destination;
    ngx_table_elt_t                  *_Nullable _In_pool overwrite;
    ngx_table_elt_t                  *_Nullable _In_pool date;
#endif

    ngx_table_elt_t                  *_Nullable _In_pool cookie;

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

/* a request's body: it and all its parts (temp file, chain links, buffer
   structs, the buffer read into, the chunked state) are blocks of r->pool */
typedef struct {
    ngx_temp_file_t                  *_Nullable _In_pool temp_file;
    ngx_chain_t                      *_Nullable _In_pool bufs;
    ngx_buf_t                        *_Nullable _In_pool buf;
    off_t                             rest;
    off_t                             received;
    ngx_chain_t                      *_Nullable _In_pool free;
    ngx_chain_t                      *_Nullable _In_pool busy;
    ngx_http_chunked_t               *_Nullable _In_pool chunked;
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


/* from ngx_http_request.h: pool is the request's pool, the one its _In_pool fields point into;
   a subrequest shares its main request's pool, so main and parent are in it too */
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

    ngx_http_upstream_t              *_Nullable upstream;
    ngx_array_t                      *upstream_states;
                                         /* of ngx_http_upstream_state_t */

    ngx_pool_t                       *_In_pool pool;
    ngx_buf_t                        *_Nullable header_in;

    ngx_http_headers_in_t             headers_in;
    ngx_http_headers_out_t            headers_out;

    ngx_http_request_body_t          *_Nullable _In_pool request_body;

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
    ngx_http_request_t               *_In_pool main;
    ngx_http_request_t               *_Nullable _In_pool parent;
    ngx_http_postponed_request_t     *_Nullable _In_pool postponed;
    ngx_http_post_subrequest_t       *_Nullable post_subrequest;
    ngx_http_posted_request_t        *_Nullable _In_pool posted_requests;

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

    ngx_http_cleanup_t               *_Nullable _In_pool cleanup;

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

    u_char                           *_Unchecked _Nullable header_name_start;
    u_char                           *_Unchecked _Nullable header_name_end;
    u_char                           *_Unchecked _Nullable header_start;
    u_char                           *_Unchecked _Nullable header_end;

    /*
     * a memory that can be reused after parsing a request line
     * via ngx_http_ephemeral_t
     */

    /* the parser's positions in the buffer it parses (r->header_in for HTTP/1):
       taken as addresses and turned into bytes of that buffer, bounded by it */

    u_char                           *_Unchecked _Nullable uri_start;
    u_char                           *_Unchecked _Nullable uri_end;
    u_char                           *_Unchecked _Nullable uri_ext;
    u_char                           *_Unchecked _Nullable args_start;
    u_char                           *_Unchecked _Nullable request_start;
    u_char                           *_Unchecked _Nullable request_end;
    u_char                           *_Unchecked _Nullable method_end;
    u_char                           *_Unchecked _Nullable schema_start;
    u_char                           *_Unchecked _Nullable schema_end;
    u_char                           *_Unchecked _Nullable host_start;
    u_char                           *_Unchecked _Nullable host_end;

    unsigned                          http_minor:16;
    unsigned                          http_major:16;
};

/* from ngx_http_request.h: an http connection, c->data between requests. Its address conf
   and conf ctx are the configuration's, which outlives every connection. busy and
   free are the large header buffers (blocks of the connection's pool), null when
   there are none */
typedef struct {
    ngx_http_addr_conf_t             *_Static addr_conf;
    ngx_http_conf_ctx_t              *_Static conf_ctx;

#if (NGX_HTTP_SSL || NGX_COMPAT)
    ngx_str_t                        *_Nullable _In_pool ssl_servername;
#if (NGX_PCRE)
    ngx_http_regex_t                 *_Static _Nullable ssl_servername_regex;
#endif
#endif

    ngx_chain_t                      *_Nullable busy;
    ngx_int_t                         nbusy;

    ngx_chain_t                      *_Nullable _In_pool free;

    ngx_msec_t                        keepalive_timeout;

    unsigned                          ssl:1;
    unsigned                          proxy_protocol:1;
} ngx_http_connection_t;

/* from ngx_http_core_module.h: virtual_names is null when the address has one
   server with no names to look up; both are the configuration's */
struct ngx_http_addr_conf_s {
    ngx_http_core_srv_conf_t  *_Static default_server;

    ngx_http_virtual_names_t  *_Static _Nullable virtual_names;

    unsigned                   ssl:1;
    unsigned                   http2:1;
    unsigned                   quic:1;
    unsigned                   proxy_protocol:1;
};

/* from ngx_http.h: a connection log's data; request is null between requests.
   Back pointers to the connection and to requests in pools of their own: only
   the log handlers (in __unsafe) follow them */
struct ngx_http_log_ctx_s {
    ngx_connection_t    *_Unchecked connection;
    ngx_http_request_t  *_Unchecked _Nullable request;
    ngx_http_request_t  *_Unchecked _Nullable current_request;
};

/* from ngx_http_request.h: the requests waiting to run, null after the last;
   a posted request and its request are blocks of the main request's pool,
   which its subrequests share */
struct ngx_http_posted_request_s {
    ngx_http_request_t               *_In_pool request;
    ngx_http_posted_request_t        *_Nullable _In_pool next;
};

struct ngx_http_postponed_request_s {
    ngx_http_request_t               *_Nullable _In_pool request;
    ngx_chain_t                      *_Nullable _In_pool out;
    ngx_http_postponed_request_t     *_Nullable _In_pool next;
};

/* a cleanup's data is its handler's, passed back to it only */
struct ngx_http_cleanup_s {
    ngx_http_cleanup_pt               handler;
    void                             *_Unchecked _Nullable data;
    ngx_http_cleanup_t               *_Nullable _In_pool next;
};

/* as nginx declares them: they free nothing and keep no pointer the module passes */
ngx_int_t ngx_http_discard_request_body(ngx_http_request_t *r);
/* frees nothing of c but its pool, which ngx_http_close_connection took */
void ngx_close_connection(ngx_connection_t *c);
/* the handler's calls, as nginx declares them: they free nothing the module
   passes; what they keep (the output chain, the open file) is pool memory of r */
ngx_int_t ngx_http_arg(ngx_http_request_t *r, u_char *__counted_by(len) name, size_t len,
    ngx_str_t *value);
ngx_int_t ngx_http_set_disable_symlinks(ngx_http_request_t *r,
    ngx_http_core_loc_conf_t *clcf, ngx_str_t *path, ngx_open_file_info_t *of);
ngx_int_t ngx_http_set_etag(ngx_http_request_t *r);
ngx_int_t ngx_http_set_content_type(ngx_http_request_t *r);
ngx_int_t ngx_http_send_header(ngx_http_request_t *r);
ngx_int_t ngx_http_output_filter(ngx_http_request_t *r, ngx_chain_t *_Nullable chain);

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


/*
 * The request lifetime, ngx_http_request.c. Each of these may end the request
 * it is passed (or the connection's): ngx_http_close_request frees r once
 * r->main->count reaches zero, by destroying r's pool (r is its first block),
 * and ngx_http_close_connection destroys the connection's pool. The checker is
 * not told that they free (see ngx_http_request_pool_free there), so a use of
 * r after one is not refused; what keeps nginx from one is the count and
 * c->destroyed. Otherwise they keep no pointer they are passed.
 */
void ngx_http_init_connection(ngx_connection_t *c);
void ngx_http_process_request(ngx_http_request_t *r);
ngx_int_t ngx_http_process_request_uri(ngx_http_request_t *r);
ngx_int_t ngx_http_set_virtual_server(ngx_http_request_t *r, ngx_str_t *host);
void ngx_http_finalize_request(ngx_http_request_t *r, ngx_int_t rc);
void ngx_http_close_request(ngx_http_request_t *r, ngx_int_t rc);
void ngx_http_free_request(ngx_http_request_t *r, ngx_int_t rc);
void ngx_http_close_connection(ngx_connection_t *c);
void ngx_http_run_posted_requests(ngx_connection_t *c);
ngx_int_t ngx_http_post_request(ngx_http_request_t *r,
    ngx_http_posted_request_t *_Nullable pr);
void ngx_http_block_reading(ngx_http_request_t *r);
void ngx_http_test_reading(ngx_http_request_t *r);
void ngx_http_request_empty_handler(ngx_http_request_t *r);
void ngx_http_empty_handler(ngx_event_t *wev);
ngx_int_t ngx_http_send_special(ngx_http_request_t *r, ngx_uint_t flags);
/* the phase engine and what it runs, which may end r as above */
void ngx_http_handler(ngx_http_request_t *r);
void ngx_http_core_run_phases(ngx_http_request_t *r);
ngx_int_t ngx_http_internal_redirect(ngx_http_request_t *r, ngx_str_t *uri,
    ngx_str_t *_Nullable args);
ngx_int_t ngx_http_named_location(ngx_http_request_t *r, ngx_str_t *name);
ngx_int_t ngx_http_special_response_handler(ngx_http_request_t *r,
    ngx_int_t error);
void ngx_http_discarded_request_body_handler(ngx_http_request_t *r);

/* host->data may be set to a block of pool; portp is null when not wanted */
ngx_int_t ngx_http_validate_host(ngx_str_t *host, in_port_t *_Nullable portp,
    ngx_pool_t *pool, ngx_uint_t alloc);
/* as nginx declares them: they free nothing and keep no pointer they are
   passed; the parsers set r's *_start and *_end pointers into b */
ngx_int_t ngx_http_parse_request_line(ngx_http_request_t *r, ngx_buf_t *b);
ngx_int_t ngx_http_parse_header_line(ngx_http_request_t *r, ngx_buf_t *b,
    ngx_uint_t allow_underscores);
ngx_int_t ngx_http_parse_complex_uri(ngx_http_request_t *r,
    ngx_uint_t merge_slashes);
ngx_int_t ngx_handle_read_event(ngx_event_t *rev, ngx_uint_t flags);
ngx_int_t ngx_handle_write_event(ngx_event_t *wev, size_t lowat);
void ngx_reusable_connection(ngx_connection_t *c, ngx_uint_t reusable);
ngx_int_t ngx_tcp_nodelay(ngx_connection_t *c);
off_t ngx_atoof(u_char *__counted_by(n) line, size_t n);
time_t ngx_atotm(u_char *__counted_by(n) line, size_t n);
/* reads the PROXY protocol header at the start of buf..last; the result is the
   byte after it, in buf..last, or null on an error */
u_char *_Nullable ngx_proxy_protocol_read(ngx_connection_t *c,
    u_char *__ended_by(last) buf, u_char *last);

/* from ngx_http_request.h: null when the request or its pool cannot be allocated */
ngx_http_request_t *_Nullable ngx_http_create_request(ngx_connection_t *c);

/* fills r->headers_in.user and passwd from the Authorization header */
ngx_int_t ngx_http_auth_basic_user(ngx_http_request_t *r);

#endif
