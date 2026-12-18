/* Types file for what the Safe C files (ngx_file.c, ngx_http_mp4_module.c) use of nginx's
   core headers. nginx's headers stay unchanged; this restates the structs and functions
   those files touch, with the bounds and nullability nginx's code keeps but does not write down. */
/* nginx's own core headers include <ngx_core.h> again while it is being read; those
   nested includes pass straight through, and only the outermost one restates. */
#ifdef NGX_CORE_SAFE_C_TYPES
#include_next <ngx_core.h>
#else
#define NGX_CORE_SAFE_C_TYPES
#include_next <ngx_core.h>
#pragma clang safe_c types

/* from ngx_string.h: data holds len bytes */
typedef struct {
    size_t      len;
    u_char     *__counted_by(len) data;
} ngx_str_t;

/* from ngx_string.h: data holds len bytes. A bound cannot name a bit-field, so
   data is _Unchecked: checked code follows it only through ngx_safe_var_data
   (ngx_safe_types.h), which bounds it by len, and sets it only with its len,
   through ngx_safe_var_set. __unsafe_indexable and not single: a single pointer needs one
   byte, and a value may have none (storing an empty value into one traps). */
typedef struct {
    unsigned    len:28;

    unsigned    valid:1;
    unsigned    no_cacheable:1;
    unsigned    not_found:1;
    unsigned    escape:1;

    u_char     *__unsafe_indexable _Unchecked _Nullable data;
} ngx_variable_value_t;

/* from ngx_hash.h: value is whatever the hash keeps for the key (a variable for
   variables_keys); a user of the hash says what, in a small __unsafe function */
typedef struct {
    ngx_str_t         key;
    ngx_uint_t        key_hash;
    void             *_Unchecked _Nullable value;
} ngx_hash_key_t;

/* pos..last is the data; start..end the whole buffer. A file buffer (in_file) leaves
   both pairs null, so each pair is nullable together. */
struct ngx_buf_s {
    u_char          *__ended_by(last) _In_pool pos;
    u_char          *_In_pool last;
    off_t            file_pos;
    off_t            file_last;

    u_char          *__ended_by(end) _In_pool start;
    u_char          *_In_pool end;
    ngx_buf_tag_t    _Static tag;
    ngx_file_t      *_Nullable _In_pool file;
    ngx_buf_t       *_Nullable _In_pool shadow;

    unsigned         temporary:1;
    unsigned         memory:1;
    unsigned         mmap:1;
    unsigned         recycled:1;
    unsigned         in_file:1;
    unsigned         flush:1;
    unsigned         sync:1;
    unsigned         last_buf:1;
    unsigned         last_in_chain:1;
    unsigned         last_shadow:1;
    unsigned         temp_file:1;
    int              num;
};

struct ngx_chain_s {
    ngx_buf_t    *_Nullable _In_pool buf;
    ngx_chain_t  *_Nullable _In_pool next;
};

/* from ngx_file.h, unchanged */
struct ngx_file_s {
    ngx_fd_t                   fd;
    ngx_str_t                  name;
    ngx_file_info_t            info;

    off_t                      offset;
    off_t                      sys_offset;

    ngx_log_t                 *log;

#if (NGX_THREADS || NGX_COMPAT)
    ngx_int_t                (*thread_handler)(ngx_thread_task_t *task,
                                               ngx_file_t *file);
    void                      *thread_ctx;
    ngx_thread_task_t         *thread_task;
#endif

#if (NGX_HAVE_FILE_AIO || NGX_COMPAT)
    ngx_event_aio_t           *aio;
#endif

    unsigned                   valid_info:1;
    unsigned                   directio:1;
};

/* from ngx_array.h: elts is in pool (ngx_array_init and ngx_array_push allocate it there,
   or the caller points it into a block of that pool), and pool is the pool's handle */
typedef struct {
    void        *_Nullable _In_pool elts;
    ngx_uint_t   nelts;
    size_t       size;
    ngx_uint_t   nalloc;
    ngx_pool_t  *_In_pool pool;
} ngx_array_t;

/* from ngx_conf_file.h: pool is the configuration pool */
struct ngx_conf_s {
    char                 *name;
    ngx_array_t          *args;

    ngx_cycle_t          *cycle;
    ngx_pool_t           *_In_pool pool;
    ngx_pool_t           *temp_pool;
    ngx_conf_file_t      *conf_file;
    ngx_log_t            *log;

    void                 *ctx;
    ngx_uint_t            module_type;
    ngx_uint_t            cmd_type;

    ngx_conf_handler_pt   handler;
    void                 *handler_conf;
};

/* as nginx declares them: they free nothing and keep no pointer they are passed */
void ngx_log_error_core(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *fmt, ...);
/* what it keeps (the open file) is pool memory of pool */
ngx_int_t ngx_open_cached_file(ngx_open_file_cache_t *_Nullable cache, ngx_str_t *name,
    ngx_open_file_info_t *of, ngx_pool_t *pool);
/* reads up to size bytes into buf; keeps no pointer it is given */
ssize_t ngx_read_file(ngx_file_t *file, u_char *__counted_by(size) buf, size_t size,
    off_t offset);

void *_Nullable _In_pool ngx_palloc(ngx_pool_t *pool, size_t size) __attribute__((malloc, alloc_size(2)));
void *_Nullable _In_pool ngx_pnalloc(ngx_pool_t *pool, size_t size) __attribute__((malloc, alloc_size(2)));
void *_Nullable _In_pool _Zeroed ngx_pcalloc(ngx_pool_t *pool, size_t size) __attribute__((malloc, alloc_size(2)));
/* ngx_alloc is malloc with a log message on failure; ngx_free is free */
void *_Owned _Nullable ngx_alloc(size_t size, ngx_log_t *log) __attribute__((malloc, alloc_size(1)));
/* from ngx_inet.h, unchanged: an address; sockaddr is a block of the pool it was made in */
typedef struct {
    struct sockaddr          *sockaddr;
    socklen_t                 socklen;
    ngx_str_t                 name;
} ngx_addr_t;

/* from ngx_inet.h: ngx_parse_url fills it; addrs (blocks of the pool) and err (a literal)
   are read by accessors */
typedef struct {
    ngx_str_t                 url;
    ngx_str_t                 host;
    ngx_str_t                 port_text;
    ngx_str_t                 uri;

    in_port_t                 port;
    in_port_t                 default_port;
    in_port_t                 last_port;
    int                       family;

    unsigned                  listen:1;
    unsigned                  uri_part:1;
    unsigned                  no_resolve:1;

    unsigned                  no_port:1;
    unsigned                  wildcard:1;

    socklen_t                 socklen;
    ngx_sockaddr_t            sockaddr;

    ngx_addr_t               *_Unchecked _Nullable addrs;
    ngx_uint_t                naddrs;

    char                     *_Unchecked _Nullable err;
} ngx_url_t;

/* from ngx_module.h: a module's static description. ctx is the module type's context
   struct (a static of the module), kept for its value: only nginx's own code (the module
   type's) reads it, as that type. name, signature and commands are statics too. */
struct ngx_module_s {
    ngx_uint_t            ctx_index;
    ngx_uint_t            index;

    char                 *_Static _Nullable name;

    ngx_uint_t            spare0;
    ngx_uint_t            spare1;

    ngx_uint_t            version;
    const char           *_Static signature;

    const void           *_Unchecked ctx;
    ngx_command_t        *_Static _Nullable commands;
    ngx_uint_t            type;

    ngx_int_t           (*init_master)(ngx_log_t *log);

    ngx_int_t           (*init_module)(ngx_cycle_t *cycle);

    ngx_int_t           (*init_process)(ngx_cycle_t *cycle);
    ngx_int_t           (*init_thread)(ngx_cycle_t *cycle);
    void                (*exit_thread)(ngx_cycle_t *cycle);
    void                (*exit_process)(ngx_cycle_t *cycle);

    void                (*exit_master)(ngx_cycle_t *cycle);

    uintptr_t             spare_hook0;
    uintptr_t             spare_hook1;
    uintptr_t             spare_hook2;
    uintptr_t             spare_hook3;
    uintptr_t             spare_hook4;
    uintptr_t             spare_hook5;
    uintptr_t             spare_hook6;
    uintptr_t             spare_hook7;
};

/* a pool owns its blocks; destroying it frees them all */
ngx_pool_t *_Owned _Nullable ngx_create_pool(size_t size, ngx_log_t *log);
void ngx_destroy_pool(ngx_pool_t *_Owned pool);
/* writes at most len bytes of sa's text to text */
size_t ngx_sock_ntop(struct sockaddr *sa, socklen_t socklen, u_char *__counted_by(len) text,
    size_t len, ngx_uint_t port);
/* writes at most max bytes to buf */
u_char *ngx_snprintf(u_char *__counted_by(max) buf, size_t max, const char *fmt, ...);
ngx_int_t ngx_atoi(u_char *__counted_by(n) line, size_t n);
/* writes the hashed levels into the len bytes of file */
void ngx_create_hashed_filename(ngx_path_t *path, u_char *__counted_by(len) file, size_t len);
/* conf handlers return NGX_CONF_OK (null), NGX_CONF_ERROR or a static message */
char *_Nullable ngx_conf_set_path_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
char *_Nullable ngx_conf_set_access_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
char *_Nullable ngx_conf_set_msec_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
char *_Nullable ngx_conf_set_flag_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
/* from ngx_conf_file.h: a directive of a module's static table. post is
   whatever its set handler reads (a ngx_conf_post_t, an enum table); only
   nginx's configuration code follows it */
struct ngx_command_s {
    ngx_str_t             name;
    ngx_uint_t            type;
    char               *(*set)(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
    ngx_uint_t            conf;
    ngx_uint_t            offset;
    const void           *_Unchecked _Nullable post;
};

/* set by its initializer and only read: nginx's conf code calls its handler */
__unsafe extern ngx_conf_post_t  ngx_conf_size_nonzero_post;

char *_Nullable ngx_conf_set_size_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
char *_Nullable ngx_conf_set_enum_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
/* from ngx_file.h. data is the owning module's and only compared; conf_file is
   the configuration file name, read only by log messages */
typedef struct {
    ngx_str_t                  name;
    size_t                     len;
    size_t                     level[NGX_MAX_PATH_LEVEL];
    ngx_path_manager_pt        manager;
    ngx_path_purger_pt         purger;
    ngx_path_loader_pt         loader;
    void                      *_Unchecked _Nullable data;
    u_char                    *_Unchecked _Nullable conf_file;
    ngx_uint_t                 line;
} ngx_path_t;

/* from ngx_file.h; warn is a string literal */
typedef struct {
    ngx_file_t                 file;
    off_t                      offset;
    ngx_path_t                *path;
    ngx_pool_t                *pool;
    char                      *_Static warn;
    ngx_uint_t                 access;
    unsigned                   log_level:8;
    unsigned                   persistent:1;
    unsigned                   clean:1;
    unsigned                   thread_write:1;
} ngx_temp_file_t;

/* from ngx_file.h, unchanged */
typedef struct {
    ngx_uint_t                 access;
    ngx_uint_t                 path_access;
    time_t                     time;
    ngx_fd_t                   fd;
    unsigned                   create_path:1;
    unsigned                   delete_file:1;
    ngx_log_t                 *log;
} ngx_ext_rename_file_t;

typedef struct {
    off_t                      size;
    size_t                     buf_size;
    ngx_uint_t                 access;
    time_t                     time;
    ngx_log_t                 *log;
} ngx_copy_file_t;

/* data is set and read back by ngx_walk_tree only inside __unsafe helpers */
struct ngx_tree_ctx_s {
    off_t                      size;
    off_t                      fs_size;
    ngx_uint_t                 access;
    time_t                     mtime;

    ngx_tree_init_handler_pt   init_handler;
    ngx_tree_handler_pt        file_handler;
    ngx_tree_handler_pt        pre_tree_handler;
    ngx_tree_handler_pt        post_tree_handler;
    ngx_tree_handler_pt        spec_handler;

    void                      *_Unchecked _Nullable data;
    size_t                     alloc;

    ngx_log_t                 *log;
};

/* name->data may be set to a block of cycle->pool (ngx_get_full_name) */
ngx_int_t ngx_conf_full_name(ngx_cycle_t *cycle, ngx_str_t *name, ngx_uint_t conf_prefix);
/* dir keeps the DIR * that ngx_close_dir (closedir) frees */
ngx_int_t ngx_open_dir(ngx_str_t *name, ngx_dir_t *dir);
ngx_int_t ngx_read_dir(ngx_dir_t *dir);
/* the result is a block of p with size bytes of data */
ngx_pool_cleanup_t *_Nullable ngx_pool_cleanup_add(ngx_pool_t *p, size_t size);
ngx_fd_t ngx_open_tempfile(u_char *name, ngx_uint_t persistent, ngx_uint_t access);
ngx_int_t ngx_set_file_time(u_char *name, ngx_fd_t fd, time_t s);
ssize_t ngx_write_chain_to_file(ngx_file_t *file, ngx_chain_t *in, off_t offset, ngx_pool_t *pool);
/* a buffer of size bytes, the buffer struct and its bytes both blocks of pool */
ngx_buf_t *_Nullable _In_pool ngx_create_temp_buf(ngx_pool_t *pool, size_t size) __attribute__((malloc));
/* a chain link of pool: one ngx_free_chain gave back, or a new block */
ngx_chain_t *_Nullable _In_pool ngx_alloc_chain_link(ngx_pool_t *pool) __attribute__((malloc));
/* an array of n elements of size bytes, a block of p with its elements in p */
ngx_array_t *_Nullable _In_pool ngx_array_create(ngx_pool_t *p, ngx_uint_t n, size_t size) __attribute__((malloc));
/* fill u (or addr) with blocks of pool; keep no pointer they are passed */
ngx_int_t ngx_parse_url(ngx_pool_t *pool, ngx_url_t *u);
ngx_int_t ngx_parse_addr(ngx_pool_t *pool, ngx_addr_t *addr, u_char *__counted_by(len) text, size_t len);
void ngx_inet_set_port(struct sockaddr *sa, in_port_t port);

/* as nginx declares them, with the bounds they keep: they free nothing and keep no pointer
   they are passed; a name with no bytes may be null */
ngx_int_t ngx_strncasecmp(u_char *__counted_by(n) s1, u_char *__counted_by(n) s2, size_t n);
/* with dst null, counts the bytes to escape; else writes them escaped into dst, which has
   size + 2 * that count bytes */
uintptr_t ngx_escape_uri(u_char *_Nullable dst, u_char *__counted_by(size) src, size_t size,
    ngx_uint_t type);
void ngx_strlow(u_char *__counted_by(n) dst, u_char *__counted_by(n) src, size_t n);
u_char *ngx_hex_dump(u_char *__counted_by(len * 2) dst, u_char *__counted_by(len) src, size_t len);
void *_Nullable ngx_hash_find(ngx_hash_t *hash, ngx_uint_t key, u_char *__counted_by(len) name,
    size_t len);
void *_Nullable ngx_hash_find_combined(ngx_hash_combined_t *hash, ngx_uint_t key,
    u_char *_Nullable __counted_by(len) name, size_t len);
ngx_uint_t ngx_hash_key(u_char *__counted_by(len) data, size_t len);
ngx_uint_t ngx_hash_strlow(u_char *_Nullable __counted_by(n) dst, u_char *__counted_by(n) src,
    size_t n);
uint64_t ngx_siphash(uint64_t k0, uint64_t k1, u_char *__counted_by(len) data, size_t len);
ssize_t ngx_parse_size(ngx_str_t *line);
in_port_t ngx_inet_get_port(struct sockaddr *sa);
/* s is null to only fill c->local_sockaddr */
ngx_int_t ngx_connection_local_sockaddr(ngx_connection_t *c, ngx_str_t *_Nullable s,
    ngx_uint_t port);
/* value points into c->proxy_protocol */
ngx_int_t ngx_proxy_protocol_get_tlv(ngx_connection_t *c, ngx_str_t *name, ngx_str_t *value);
/* writes the 29 bytes of "Mon, 28 Sep 1970 06:00:00 GMT" */
u_char *ngx_http_time(u_char *__counted_by(29) buf, time_t t);
/* name->data may be set to a block of pool */
ngx_int_t ngx_get_full_name(ngx_pool_t *pool, ngx_str_t *prefix, ngx_str_t *name);

/* from ngx_connection.h. data is whatever the module that owns the connection
   put there (an http connection or a request, a mail session), read and set
   only through typed accessors in ngx_safe_types.h. The connection itself is
   an element of the cycle's connections array, not a pool block: closing it
   destroys pool, never the struct. pool is the connection's own (an accepted one's;
   a mail auth_http peer holds its request's, an upstream none), so a borrow of a
   block of it ends when the connection is passed to a call that may change it.
   buffer is null until a module makes one; accepting a connection sets both its
   addresses. data of a mail peer is its client connection (ngx_mail_safe.h). */
struct ngx_connection_s {
    void               *_Unchecked _Nullable data;
    ngx_event_t        *read;
    ngx_event_t        *write;

    ngx_socket_t        fd;

    ngx_recv_pt         recv;
    ngx_send_pt         send;
    ngx_recv_chain_pt   recv_chain;
    ngx_send_chain_pt   send_chain;

    ngx_listening_t    *listening;

    off_t               sent;

    ngx_log_t          *log;

    ngx_pool_t         *_Owned _Nullable pool;

    int                 type;

    struct sockaddr    *sockaddr;
    socklen_t           socklen;
    ngx_str_t           addr_text;

    ngx_proxy_protocol_t  *_Nullable proxy_protocol;

#if (NGX_QUIC || NGX_COMPAT)
    ngx_quic_stream_t     *_Nullable quic;
#endif

#if (NGX_SSL || NGX_COMPAT)
    ngx_ssl_connection_t  *_Nullable ssl;
#endif

    ngx_udp_connection_t  *_Nullable udp;

    struct sockaddr    *local_sockaddr;
    socklen_t           local_socklen;

    ngx_buf_t          *_Nullable buffer;

    ngx_queue_t         queue;

    ngx_atomic_uint_t   number;

    ngx_msec_t          start_time;
    ngx_uint_t          requests;

    unsigned            buffered:8;

    unsigned            log_error:3;     /* ngx_connection_log_error_e */

    unsigned            timedout:1;
    unsigned            error:1;
    unsigned            destroyed:1;
    unsigned            pipeline:1;

    unsigned            idle:1;
    unsigned            reusable:1;
    unsigned            close:1;
    unsigned            shared:1;

    unsigned            sendfile:1;
    unsigned            sndlowat:1;
    unsigned            tcp_nodelay:2;   /* ngx_connection_tcp_nodelay_e */
    unsigned            tcp_nopush:2;    /* ngx_connection_tcp_nopush_e */

    unsigned            need_last_buf:1;
    unsigned            need_flush_buf:1;

#if (NGX_HAVE_SENDFILE_NODISKIO || NGX_COMPAT)
    unsigned            busy_count:2;
#endif

    unsigned            ktls_recv:1;

    /* http: c->data is a live request (not the http connection); cleared
       by the request free before its pool is destroyed */
    unsigned            http_request:1;

#if (NGX_THREADS || NGX_COMPAT)
    ngx_thread_task_t  *_Nullable sendfile_task;
#endif
};

/* from ngx_hash.h: a header. lowcase_key has key.len bytes, a length a bound
   cannot name (it is in key), so it is _Unchecked and set from a local that has
   them; next links the headers of one name (null after the last), all of one list in one pool */
struct ngx_table_elt_s {
    ngx_uint_t        hash;
    ngx_str_t         key;
    ngx_str_t         value;
    u_char           *__unsafe_indexable _Unchecked _Nullable lowcase_key;
    ngx_table_elt_t  *_Nullable _In_pool next;
};

#endif
