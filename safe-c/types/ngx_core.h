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
#endif
