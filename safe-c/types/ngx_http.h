/* Types file for what ngx_http_mp4_module.c uses of nginx's core and http headers.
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
    ngx_buf_tag_t    tag;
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

void *_Nullable _In_pool ngx_palloc(ngx_pool_t *pool, size_t size) __attribute__((malloc, alloc_size(2)));
void *_Nullable _In_pool ngx_pnalloc(ngx_pool_t *pool, size_t size) __attribute__((malloc, alloc_size(2)));
void *_Nullable _In_pool _Zeroed ngx_pcalloc(ngx_pool_t *pool, size_t size) __attribute__((malloc, alloc_size(2)));
#endif
