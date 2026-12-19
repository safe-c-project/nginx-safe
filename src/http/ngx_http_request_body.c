
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


/*
 * Safe C port (nginx 1.31.8). Who owns what:
 *
 * - The request body (r->request_body), its chunked state, temp file, chain
 *   links and the buffers it reads into are blocks of r->pool. r is passed in
 *   by its caller (a phase handler, or the request's read event found through
 *   ngx_http_conn_request(c)); rb and everything else read from r is a borrow
 *   of r, read again after any call passed r (the body filters, the post
 *   handler, finalize).
 * - The main request's count changes only through ngx_http_main_ref and
 *   ngx_http_main_unref (ngx_http_safe.h), which stop instead of wrapping.
 * - The body filter makes shadow buffers over the buffer it is given (the
 *   header buffer or rb->buf): each shadow's start..end is the rest of that
 *   buffer, made from its start so the bounds are the buffer's own. Every
 *   move of pos or last is an offset checked against those bounds.
 * - A pipelined request read with the body is copied into r->header_in or a
 *   large header buffer of the connection's pool, which outlives r.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_safe_types.h"
#include "ngx_safe_log.h"
#include "ngx_http_safe.h"


static void ngx_http_read_client_request_body_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_do_read_client_request_body(ngx_http_request_t *r);
static ngx_int_t ngx_http_copy_pipelined_header(ngx_http_request_t *r,
    const u_char *__counted_by(n) p, size_t n);
static ngx_int_t ngx_http_write_request_body(ngx_http_request_t *r);
static ngx_int_t ngx_http_read_discarded_request_body(ngx_http_request_t *r);
static ngx_int_t ngx_http_discard_request_body_filter(ngx_http_request_t *r,
    const u_char *__counted_by(n) p, size_t n, size_t *used);
static ngx_int_t ngx_http_discard_header_in(ngx_http_request_t *r);
static ngx_int_t ngx_http_copy_pipelined_body(ngx_http_request_t *r);
static ngx_int_t ngx_http_test_expect(ngx_http_request_t *r);

/*
 * What the body filter is given: nothing (to update its chains), the header
 * buffer's pre-read body, or rb->buf. nginx passes a one-link chain on the
 * stack; the filter reads the buffer from r itself, so the buffer is not a
 * second argument reaching r's memory.
 */
#define NGX_HTTP_RB_IN_NONE    0
#define NGX_HTTP_RB_IN_HEADER  1
#define NGX_HTTP_RB_IN_BUF     2

static ngx_int_t ngx_http_request_body_filter(ngx_http_request_t *r,
    ngx_uint_t in);
static ngx_int_t ngx_http_request_body_length_filter(ngx_http_request_t *r,
    ngx_uint_t in);
static ngx_int_t ngx_http_request_body_chunked_filter(ngx_http_request_t *r,
    ngx_uint_t in);


/* ---- helpers ---- */


/* the body of r: set by ngx_http_read_client_request_body (or the chunked
   discard filter) before anything below that reads it runs */
static ngx_http_request_body_t *
ngx_http_rb(const ngx_http_request_t *r)
{
    if (r->request_body == NULL) {
        ngx_abort();
    }

    return r->request_body;
}


/* see ngx_http_request.c: the buffer the request's header was read into */
static ngx_buf_t *
ngx_http_rb_header_in(const ngx_http_request_t *r)
{
    if (r->header_in == NULL) {
        ngx_abort();
    }

    return r->header_in;
}


/* rb->buf, made before the body is read into it */
static ngx_buf_t *
ngx_http_rb_buf(const ngx_http_request_body_t *rb)
{
    if (rb->buf == NULL) {
        ngx_abort();
    }

    return rb->buf;
}


/* rb->chunked, made by the chunked filter's first call */
static ngx_http_chunked_t *
ngx_http_rb_chunked(const ngx_http_request_body_t *rb)
{
    if (rb->chunked == NULL) {
        ngx_abort();
    }

    return rb->chunked;
}


/* a link's buffer: ngx_chain_get_free_buf and the filters always set one */
static ngx_buf_t *
ngx_http_rb_link_buf(const ngx_chain_t *cl)
{
    if (cl->buf == NULL) {
        ngx_abort();
    }

    return cl->buf;
}


/*
 * tail->next = cl: links of one chain, both from r's pool
 * (ngx_chain_get_free_buf or ngx_alloc_chain_link with r->pool). __unsafe:
 * tail is a local set in a loop, whose pool the checker does not carry.
 */
__unsafe static void
ngx_http_rb_link_append(ngx_chain_t *tail, ngx_chain_t *_Unchecked cl)
{
    tail->next = cl;
}


/* r's body's parts, blocks of r's pool */
static void
ngx_http_rb_set_buf(const ngx_http_request_t *r,
    ngx_buf_t *_Nullable _In_pool_of(r) b)
{
    ngx_http_request_body_t  *_Nullable rb;

    rb = r->request_body;

    if (rb == NULL) {
        ngx_abort();
    }

    rb->buf = b;
}


static void
ngx_http_rb_set_bufs(const ngx_http_request_t *r,
    ngx_chain_t *_Nullable _In_pool_of(r) cl)
{
    ngx_http_request_body_t  *_Nullable rb;

    rb = r->request_body;

    if (rb == NULL) {
        ngx_abort();
    }

    rb->bufs = cl;
}



static void
ngx_http_rb_set_chunked(const ngx_http_request_t *r,
    ngx_http_chunked_t *_Nullable _In_pool_of(r) ch)
{
    ngx_http_request_body_t  *_Nullable rb;

    rb = r->request_body;

    if (rb == NULL) {
        ngx_abort();
    }

    rb->chunked = ch;
}


/* the configuration of r, which outlives every request of the worker */
__unsafe static ngx_http_core_loc_conf_t *_Static
ngx_http_rb_loc_conf(const ngx_http_request_t *r)
{
    return ngx_safe_http_core_loc_conf((ngx_http_request_t *) r);
}


__unsafe static ngx_http_core_srv_conf_t *_Static
ngx_http_rb_srv_conf(const ngx_http_request_t *r)
{
    return ngx_safe_http_core_srv_conf((ngx_http_request_t *) r);
}


/*
 * Blocks of r's pool for the body's parts, typed (__unsafe: ngx_pcalloc and
 * the buffer allocators return void * or nginx's undeclared types). Callers
 * pass r->pool.
 */
__attribute__((malloc)) __unsafe static ngx_http_request_body_t *_Nullable _In_pool
ngx_http_rb_alloc(const ngx_pool_t *pool)
{
    return ngx_pcalloc((ngx_pool_t *) pool, sizeof(ngx_http_request_body_t));
}


__attribute__((malloc)) __unsafe static ngx_http_chunked_t *_Nullable _In_pool
ngx_http_rb_chunked_alloc(const ngx_pool_t *pool)
{
    return ngx_pcalloc((ngx_pool_t *) pool, sizeof(ngx_http_chunked_t));
}


/* r->request_body = rb, a block of r's pool */
__unsafe static void
ngx_http_rb_set(const ngx_http_request_t *r,
    ngx_http_request_body_t *_Unchecked rb)
{
    ((ngx_http_request_t *) r)->request_body = rb;
}


/* rb->post_handler, a function pointer field: set from the caller's handler
   and called back once the body is read */
__unsafe static void
ngx_http_rb_set_post_handler(ngx_http_request_body_t *rb,
    ngx_http_client_body_handler_pt h)
{
    rb->post_handler = h;
}


static void
ngx_http_rb_post_handler_call(ngx_http_client_body_handler_pt h,
    ngx_http_request_t *r)
{
    h(r);
}


__unsafe static void
ngx_http_rb_post(ngx_http_request_t *r)
{
    r->request_body->post_handler(r);
}


/* r's event handlers, set to functions of this program or of
   ngx_http_request.c (ngx_http_block_reading and the empty handler) */
__unsafe static void
ngx_http_rb_set_read_handler(const ngx_http_request_t *r,
    void (*h)(ngx_http_request_t *r))
{
    ((ngx_http_request_t *) r)->read_event_handler =
                                               (ngx_http_event_handler_pt) h;
}


__unsafe static void
ngx_http_rb_set_write_handler(const ngx_http_request_t *r,
    void (*h)(ngx_http_request_t *r))
{
    ((ngx_http_request_t *) r)->write_event_handler =
                                               (ngx_http_event_handler_pt) h;
}


/* nginx's request handlers, called from a function of this file so that
   one of this program is stored */
static void
ngx_http_rb_block_reading(ngx_http_request_t *r)
{
    ngx_http_block_reading(r);
}


static void
ngx_http_rb_empty_handler(ngx_http_request_t *r)
{
    ngx_http_request_empty_handler(r);
}


static void
ngx_http_rb_discarded_handler(ngx_http_request_t *r)
{
    ngx_http_discarded_request_body_handler(r);
}


/* the tag of the shadow buffers this file makes (an address, compared) */
__unsafe static ngx_buf_tag_t _Static
ngx_http_rb_tag(void)
{
    return (ngx_buf_tag_t) &ngx_http_read_client_request_body;
}


/* ngx_chain_get_free_buf: a link of rb->free, or a new link with a new
   buffer struct, both blocks of r's pool; the buffer is zeroed */
__attribute__((malloc)) __unsafe static ngx_chain_t *_Nullable _In_pool
ngx_http_rb_get_free_buf(const ngx_pool_t *pool,
    ngx_http_request_body_t *_Unchecked rb)
{
    ngx_chain_t  *cl;

    cl = ngx_chain_get_free_buf((ngx_pool_t *) pool, &rb->free);
    if (cl == NULL) {
        return NULL;
    }

    ngx_memzero(cl->buf, sizeof(ngx_buf_t));

    return cl;
}


/*
 * out to the first request body filter, then ngx_chain_update_chains: out's
 * links go to rb->busy, and the busy ones with this file's tag whose bytes
 * were used go back to rb->free. __unsafe: out is still used after the call
 * passed r; its links are blocks of r's pool, which a body filter does not
 * free (the request's count keeps r, the filter runs inside its handler).
 * ngx_http_top_request_body_filter is a global set at configuration time.
 */
__unsafe static ngx_int_t
ngx_http_rb_filter_out(ngx_http_request_t *r,
    ngx_chain_t *_Unchecked _Nullable out)
{
    ngx_int_t  rc;

    rc = ngx_http_top_request_body_filter(r, out);

    ngx_chain_update_chains(r->pool, &r->request_body->free,
                            &r->request_body->busy, &out, ngx_http_rb_tag());

    return rc;
}


/* a new chain link of r's pool */
__attribute__((malloc)) __unsafe static ngx_chain_t *_Nullable _In_pool
ngx_http_rb_alloc_link(const ngx_pool_t *pool)
{
    return ngx_alloc_chain_link((ngx_pool_t *) pool);
}


/* ngx_free_chain: the link goes back on the pool's free list */
__unsafe static void
ngx_http_rb_free_link(const ngx_http_request_t *r, ngx_chain_t *_Unchecked cl)
{
    ngx_free_chain(r->pool, cl);
}


/* a zeroed buffer struct of r's pool, with no bytes of its own */
__attribute__((malloc)) __unsafe static ngx_buf_t *_Nullable _In_pool
ngx_http_rb_calloc_buf(const ngx_pool_t *pool)
{
    return ngx_calloc_buf((ngx_pool_t *) pool);
}


/* a buffer of size bytes in r's pool */
__attribute__((malloc)) __unsafe static ngx_buf_t *_Nullable _In_pool
ngx_http_rb_temp_buf(const ngx_pool_t *pool, size_t size)
{
    return ngx_create_temp_buf((ngx_pool_t *) pool, size);
}


__attribute__((malloc)) __unsafe static ngx_temp_file_t *_Nullable _In_pool
ngx_http_rb_temp_file_alloc(const ngx_pool_t *pool)
{
    return ngx_pcalloc((ngx_pool_t *) pool, sizeof(ngx_temp_file_t));
}


/*
 * The body's temp file filled in and stored as rb->temp_file: its path is
 * the configuration's, its pool r's and its log the connection's, pointers
 * the types file has as owners (ngx_temp_file_t is not restated with
 * pools); warn is a literal. tf is a block of r's pool.
 */
__unsafe static void
ngx_http_rb_temp_file_init(const ngx_http_request_t *r,
    ngx_temp_file_t *_Unchecked tf)
{
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_safe_http_core_loc_conf((ngx_http_request_t *) r);

    tf->file.fd = NGX_INVALID_FILE;
    tf->file.log = r->connection->log;
    tf->path = clcf->client_body_temp_path;
    tf->pool = r->pool;
    tf->warn = "a client request body is buffered to a temporary file";
    tf->log_level = r->request_body_file_log_level;
    tf->persistent = r->request_body_in_persistent_file;
    tf->clean = r->request_body_in_clean_file;

    if (r->request_body_file_group_access) {
        tf->access = 0660;
    }

    r->request_body->temp_file = tf;
}


__unsafe static ngx_int_t
ngx_http_rb_create_temp_file(ngx_temp_file_t *tf)
{
    return ngx_create_temp_file(&tf->file, tf->path, tf->pool,
                                tf->persistent, tf->clean, tf->access);
}


/* writes the chain to the temp file; the links and buffers are r's pool's */
__unsafe static ssize_t
ngx_http_rb_write_chain(ngx_temp_file_t *tf, ngx_chain_t *_Unchecked bufs)
{
    return ngx_write_chain_to_temp_file(tf, bufs);
}


/* cl->buf = b, a buffer the save filter keeps: a shadow buffer of r's pool
   or one a body filter in front of it made in r's pool */
__unsafe static void
ngx_http_rb_link_set_buf(ngx_chain_t *cl, ngx_buf_t *_Unchecked b)
{
    cl->buf = b;
}


/*
 * ngx_http_parse_chunked over a buffer of r's body (rb->buf or the header
 * buffer): r is const, the parser reads it only to log.
 */
__unsafe static ngx_int_t
ngx_http_rb_parse_chunked(const ngx_http_request_t *r, ngx_buf_t *b,
    ngx_http_chunked_t *ctx)
{
    return ngx_http_parse_chunked((ngx_http_request_t *) r, b, ctx, 0);
}


/*
 * The same over n bytes at p, which the discard path reads into a stack
 * array: a buffer struct is made here over them. *used is how many of the
 * bytes the parser took.
 */
__unsafe static ngx_int_t
ngx_http_rb_parse_chunked_bytes(const ngx_http_request_t *r,
    ngx_http_chunked_t *ctx, const u_char *__counted_by(n) p, size_t n,
    size_t *used)
{
    ngx_int_t  rc;
    ngx_buf_t  b;

    ngx_memzero(&b, sizeof(ngx_buf_t));

    b.temporary = 1;
    b.start = (u_char *) p;
    b.end = (u_char *) p + n;
    b.pos = (u_char *) p;
    b.last = (u_char *) p + n;

    rc = ngx_http_parse_chunked((ngx_http_request_t *) r, &b, ctx, 0);

    *used = b.pos - p;

    return rc;
}


/* b->file = the temp file's, a field of a block of the same pool */
__unsafe static void
ngx_http_rb_buf_set_file(ngx_buf_t *b, const ngx_temp_file_t *tf)
{
    b->file = (ngx_file_t *) &tf->file;
}


/* r->header_in = b, a buffer of the connection's pool, which outlives r */
__unsafe static void
ngx_http_rb_set_header_in(const ngx_http_request_t *r, ngx_buf_t *_Unchecked b)
{
    ((ngx_http_request_t *) r)->header_in = b;
}


/*
 * A large header buffer for a pipelined request: one of hc's free list, or a
 * new one of the connection's pool, put on hc's busy list as
 * ngx_http_alloc_large_header_buffer does. hc and the buffers are blocks of
 * the connection's pool, which r does not own (no type says which pool).
 */
__unsafe static ngx_buf_t *_Nullable
ngx_http_rb_large_header_buffer(const ngx_http_request_t *r)
{
    ngx_buf_t                 *b;
    ngx_chain_t               *cl;
    ngx_http_connection_t     *hc;
    ngx_http_core_srv_conf_t  *cscf;

    hc = r->http_connection;

    if (hc->free) {
        cl = hc->free;
        hc->free = cl->next;

        b = cl->buf;

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http large header free: %p %uz",
                       b->pos, b->end - b->last);

    } else {
        cscf = ngx_safe_http_core_srv_conf((ngx_http_request_t *) r);

        b = ngx_create_temp_buf(r->connection->pool,
                                cscf->large_client_header_buffers.size);
        if (b == NULL) {
            return NULL;
        }

        cl = ngx_alloc_chain_link(r->connection->pool);
        if (cl == NULL) {
            return NULL;
        }

        cl->buf = b;

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http large header alloc: %p %uz",
                       b->pos, b->end - b->last);
    }

    cl->next = hc->busy;
    hc->busy = cl;
    hc->nbusy++;

    return b;
}


/* the cached time's seconds (ngx_time()) */
static time_t
ngx_http_rb_time_now(void)
{
    return ngx_safe_timeofday().sec;
}


/* the free bytes of b, last..end, made from start so they are b's */
static u_char *__bidi_indexable
ngx_http_rb_free_space(ngx_buf_t *b)
{
    return b->start + (b->last - b->start);
}


/* b's data moved past its first n bytes (n is at most last - pos) */
static void
ngx_http_rb_buf_skip(ngx_buf_t *b, size_t n)
{
    if (n > (size_t) (b->last - b->pos)) {
        ngx_abort();
    }

    b->pos = b->pos + n;
    b->last = b->last;
}


/* b's data used up: pos = last (a buffer with no bytes keeps its nulls) */
static void
ngx_http_rb_buf_consume(ngx_buf_t *b)
{
    ngx_http_rb_buf_skip(b, b->last - b->pos);
}


/* b's data grew by n bytes read or copied to last (at most end - last) */
static void
ngx_http_rb_buf_grow(ngx_buf_t *b, size_t n)
{
    if (n > (size_t) (b->end - b->last)) {
        ngx_abort();
    }

    ngx_safe_buf_set_data(b, b->pos - b->start, (b->last - b->start) + n);
}


/*
 * b a shadow of src's data: start and pos at src->pos, last and end at
 * src's. Made from src->start, so b's bounds are src's buffer (bounds are
 * still checked). __unsafe for the pool: b is a block of r's pool and src's
 * bytes are r's pool's (rb->buf) or the connection's (the header buffer),
 * which outlives r; no type says one pool outlives another.
 */
__unsafe static void
ngx_http_rb_buf_shadow(ngx_buf_t *b, ngx_buf_t *src)
{
    u_char  *__bidi_indexable p;

    p = src->start + (src->pos - src->start);

    b->start = p;
    b->end = src->end;
    b->pos = p;
    b->last = src->last;
}


/*
 * The offset in b of src->pos, where b is a shadow of src made before src's
 * pos moved forward: the address is checked to lie in b's start..end.
 */
static size_t
ngx_http_rb_shadow_off(const ngx_buf_t *b, const ngx_buf_t *src)
{
    uintptr_t  p;

    p = (uintptr_t) src->pos;

    if (p < (uintptr_t) b->start || p > (uintptr_t) b->end) {
        ngx_abort();
    }

    return (size_t) (p - (uintptr_t) b->start);
}


/* b->last = src->pos (see ngx_http_rb_shadow_off) */
static void
ngx_http_rb_shadow_last(ngx_buf_t *b, const ngx_buf_t *src)
{
    ngx_safe_buf_set_data(b, b->pos - b->start, ngx_http_rb_shadow_off(b, src));
}


/*
 * The pre-read body in the header buffer goes to the discard filter. The
 * header buffer is a block of the connection's pool, which r does not own,
 * so its bytes may go with r to the filter (__unsafe: r->header_in is an
 * owner field in the types file). The filter's used bytes are skipped.
 */
__unsafe static ngx_int_t
ngx_http_discard_header_in(ngx_http_request_t *r)
{
    size_t      used;
    ngx_int_t   rc;
    ngx_buf_t  *hi;

    hi = ngx_http_rb_header_in(r);

    used = 0;
    rc = ngx_http_discard_request_body_filter(r, hi->pos, hi->last - hi->pos,
                                              &used);

    ngx_http_rb_buf_skip(ngx_http_rb_header_in(r), used);

    return rc;
}


/* ---- reading the body ---- */


ngx_int_t
ngx_http_read_client_request_body(ngx_http_request_t *r,
    ngx_http_client_body_handler_pt post_handler)
{
    size_t                     preread;
    ssize_t                    size;
    ngx_int_t                  rc;
    ngx_buf_t                 *b, *hi;
    ngx_http_request_body_t   *_Nullable rb;
    ngx_http_core_loc_conf_t  *_Static clcf;

    ngx_http_main_ref(r->main);

    if (r != r->main || r->request_body || r->discard_body) {
        r->request_body_no_buffering = 0;
        ngx_http_rb_post_handler_call(post_handler, r);
        return NGX_OK;
    }

    if (ngx_http_test_expect(r) != NGX_OK) {
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
        goto done;
    }

    rb = ngx_http_rb_alloc(r->pool);
    if (rb == NULL) {
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
        goto done;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     rb->temp_file = NULL;
     *     rb->bufs = NULL;
     *     rb->buf = NULL;
     *     rb->free = NULL;
     *     rb->busy = NULL;
     *     rb->chunked = NULL;
     *     rb->received = 0;
     *     rb->filter_need_buffering = 0;
     *     rb->last_sent = 0;
     *     rb->last_saved = 0;
     */

    rb->rest = -1;
    ngx_http_rb_set_post_handler(rb, post_handler);

    ngx_http_rb_set(r, rb);

    if (r->headers_in.content_length_n < 0 && !r->headers_in.chunked) {
        r->request_body_no_buffering = 0;
        ngx_http_rb_post_handler_call(post_handler, r);
        return NGX_OK;
    }

#if (NGX_HTTP_V2)
    if (r->stream) {
        rc = ngx_http_v2_read_request_body(r);
        goto done;
    }
#endif

#if (NGX_HTTP_V3)
    if (r->http_version == NGX_HTTP_VERSION_30) {
        rc = ngx_http_v3_read_request_body(r);
        goto done;
    }
#endif

    hi = ngx_http_rb_header_in(r);
    preread = hi->last - hi->pos;

    if (preread) {

        /* there is the pre-read part of the request body */

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http client request body preread %uz", preread);

        rc = ngx_http_request_body_filter(r, NGX_HTTP_RB_IN_HEADER);

        if (rc != NGX_OK) {
            goto done;
        }

        hi = ngx_http_rb_header_in(r);

        r->request_length += preread - (hi->last - hi->pos);

        rb = ngx_http_rb(r);

        if (!r->headers_in.chunked
            && rb->rest > 0
            && rb->rest <= (off_t) (hi->end - hi->last))
        {
            /* the whole request body may be placed in r->header_in */

            b = ngx_http_rb_calloc_buf(r->pool);
            if (b == NULL) {
                rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
                goto done;
            }

            b->temporary = 1;
            ngx_http_rb_buf_shadow(b, ngx_http_rb_header_in(r));

            ngx_http_rb_set_buf(r, b);

            ngx_http_rb_set_read_handler(r,
                                    ngx_http_read_client_request_body_handler);
            ngx_http_rb_set_write_handler(r, ngx_http_rb_empty_handler);

            rc = ngx_http_do_read_client_request_body(r);
            goto done;
        }

    } else {
        /* set rb->rest */

        rc = ngx_http_request_body_filter(r, NGX_HTTP_RB_IN_NONE);

        if (rc != NGX_OK) {
            goto done;
        }
    }

    rb = ngx_http_rb(r);

    if (rb->rest == 0 && rb->last_saved) {
        /* the whole request body was pre-read */
        r->request_body_no_buffering = 0;
        ngx_http_rb_post_handler_call(post_handler, r);
        return NGX_OK;
    }

    if (rb->rest < 0) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, r->connection->log, 0,
                      "negative request body rest");
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
        goto done;
    }

    clcf = ngx_http_rb_loc_conf(r);

    size = clcf->client_body_buffer_size;
    size += size >> 2;

    /* TODO: honor r->request_body_in_single_buf */

    if (!r->headers_in.chunked && rb->rest < size) {
        size = (ssize_t) rb->rest;

        if (r->request_body_in_single_buf) {
            size += preread;
        }

        if (size == 0) {
            size++;
        }

    } else {
        size = clcf->client_body_buffer_size;
    }

    ngx_http_rb_set_buf(r, ngx_http_rb_temp_buf(r->pool, size));
    if (rb->buf == NULL) {
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
        goto done;
    }

    ngx_http_rb_set_read_handler(r, ngx_http_read_client_request_body_handler);
    ngx_http_rb_set_write_handler(r, ngx_http_rb_empty_handler);

    rc = ngx_http_do_read_client_request_body(r);

done:

    if (r->request_body_no_buffering
        && (rc == NGX_OK || rc == NGX_AGAIN))
    {
        if (rc == NGX_OK) {
            r->request_body_no_buffering = 0;

        } else {
            /* rc == NGX_AGAIN */
            r->reading_body = 1;
        }

        ngx_http_rb_set_read_handler(r, ngx_http_rb_block_reading);
        ngx_http_rb_post_handler_call(post_handler, r);
    }

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        (void) ngx_http_main_unref(r->main);
    }

    return rc;
}


ngx_int_t
ngx_http_read_unbuffered_request_body(ngx_http_request_t *r)
{
    ngx_int_t  rc;

#if (NGX_HTTP_V2)
    if (r->stream) {
        rc = ngx_http_v2_read_unbuffered_request_body(r);

        if (rc == NGX_OK) {
            r->reading_body = 0;
        }

        return rc;
    }
#endif

#if (NGX_HTTP_V3)
    if (r->http_version == NGX_HTTP_VERSION_30) {
        rc = ngx_http_v3_read_unbuffered_request_body(r);

        if (rc == NGX_OK) {
            r->reading_body = 0;
        }

        return rc;
    }
#endif

    if (r->connection->read->timedout) {
        r->connection->timedout = 1;
        return NGX_HTTP_REQUEST_TIME_OUT;
    }

    rc = ngx_http_do_read_client_request_body(r);

    if (rc == NGX_OK) {
        r->reading_body = 0;
    }

    return rc;
}


static void
ngx_http_read_client_request_body_handler(ngx_http_request_t *r)
{
    ngx_int_t  rc;

    if (r->connection->read->timedout) {
        r->connection->timedout = 1;
        ngx_http_finalize_request(r, NGX_HTTP_REQUEST_TIME_OUT);
        return;
    }

    rc = ngx_http_do_read_client_request_body(r);

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        ngx_http_finalize_request(r, rc);
    }
}


static ngx_int_t
ngx_http_do_read_client_request_body(ngx_http_request_t *r)
{
    off_t                      rest;
    size_t                     size;
    ssize_t                    n;
    ngx_int_t                  rc;
    ngx_uint_t                 flush;
    ngx_buf_t                 *buf;
    ngx_connection_t          *c;
    ngx_http_request_body_t   *rb;
    ngx_http_core_loc_conf_t  *_Static clcf;

    c = r->connection;
    flush = 1;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http read client request body");

    for ( ;; ) {
        for ( ;; ) {
            rb = ngx_http_rb(r);

            if (rb->rest == 0) {
                break;
            }

            buf = ngx_http_rb_buf(rb);

            if (buf->last == buf->end) {

                /* update chains */

                rc = ngx_http_request_body_filter(r, NGX_HTTP_RB_IN_NONE);

                if (rc != NGX_OK) {
                    return rc;
                }

                rb = ngx_http_rb(r);
                c = r->connection;

                if (rb->busy != NULL) {
                    if (r->request_body_no_buffering) {
                        if (c->read->timer_set) {
                            ngx_safe_del_timer(c->read);
                        }

                        if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
                            return NGX_HTTP_INTERNAL_SERVER_ERROR;
                        }

                        return NGX_AGAIN;
                    }

                    if (rb->filter_need_buffering) {
                        clcf = ngx_http_rb_loc_conf(r);
                        ngx_safe_add_timer(c->read, clcf->client_body_timeout);

                        if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
                            return NGX_HTTP_INTERNAL_SERVER_ERROR;
                        }

                        return NGX_AGAIN;
                    }

                    NGX_SAFE_LOG(NGX_LOG_ALERT, c->log, 0,
                                  "busy buffers after request body flush");

                    return NGX_HTTP_INTERNAL_SERVER_ERROR;
                }

                flush = 0;
                buf = ngx_http_rb_buf(rb);
                ngx_safe_buf_set_data(buf, 0, 0);
            }

            size = buf->end - buf->last;
            rest = rb->rest - (buf->last - buf->pos);

            if ((off_t) size > rest) {
                size = (size_t) rest;
            }

            if (size == 0) {
                break;
            }

            n = ngx_safe_connection_recv(c, ngx_http_rb_free_space(buf), size);

            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                           "http client request body recv %z", n);

            if (n == NGX_AGAIN) {
                break;
            }

            if (n == 0) {
                NGX_SAFE_LOG(NGX_LOG_INFO, c->log, 0,
                              "client prematurely closed connection");
            }

            if (n == 0 || n == NGX_ERROR) {
                c->error = 1;
                return NGX_HTTP_BAD_REQUEST;
            }

            ngx_http_rb_buf_grow(buf, (size_t) n);
            r->request_length += n;

            /* pass buffer to request body filter chain */

            flush = 0;

            rc = ngx_http_request_body_filter(r, NGX_HTTP_RB_IN_BUF);

            if (rc != NGX_OK) {
                return rc;
            }

            rb = ngx_http_rb(r);
            buf = ngx_http_rb_buf(rb);
            c = r->connection;

            if (rb->rest == 0) {
                break;
            }

            if (buf->last < buf->end) {
                break;
            }
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                       "http client request body rest %O",
                       ngx_http_rb(r)->rest);

        if (flush) {
            rc = ngx_http_request_body_filter(r, NGX_HTTP_RB_IN_NONE);

            if (rc != NGX_OK) {
                return rc;
            }

            c = r->connection;
        }

        rb = ngx_http_rb(r);

        if (rb->rest == 0 && rb->last_saved) {
            break;
        }

        if (!c->read->ready || rb->rest == 0) {

            clcf = ngx_http_rb_loc_conf(r);
            ngx_safe_add_timer(c->read, clcf->client_body_timeout);

            if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            return NGX_AGAIN;
        }
    }

    if (ngx_http_copy_pipelined_body(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    c = r->connection;

    if (c->read->timer_set) {
        ngx_safe_del_timer(c->read);
    }

    if (!r->request_body_no_buffering) {
        ngx_http_rb_set_read_handler(r, ngx_http_rb_block_reading);
        ngx_http_rb_post(r);
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_copy_pipelined_header(ngx_http_request_t *r,
    const u_char *__counted_by(n) p, size_t n)
{
    ngx_buf_t  *b;

    if (n == 0) {
        return NGX_OK;
    }

    b = ngx_http_rb_header_in(r);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http body pipelined header: %uz", n);

    /*
     * if there is a pipelined request in the client body buffer,
     * copy it to the r->header_in buffer if there is enough room,
     * or allocate a large client header buffer
     */

    if (n > (size_t) (b->end - b->last)) {

        b = ngx_http_rb_large_header_buffer(r);
        if (b == NULL) {
            return NGX_ERROR;
        }

        ngx_http_rb_set_header_in(r, b);

        b = ngx_http_rb_header_in(r);

        if (n > (size_t) (b->end - b->last)) {
            NGX_SAFE_LOG(NGX_LOG_ALERT, r->connection->log, 0,
                          "too large pipelined header after reading body");
            return NGX_ERROR;
        }
    }

    (void) ngx_safe_cpymem(ngx_http_rb_free_space(b), p, n);

    ngx_http_rb_buf_grow(b, n);
    r->request_length -= n;

    return NGX_OK;
}


/*
 * What is left in rb->buf after the body is a pipelined request, copied to
 * the header buffer. __unsafe: rb->buf's bytes go with r to the copy; they
 * are r's pool's (or the header buffer's, which the copy only reads) and the
 * copy frees nothing.
 */
__unsafe static ngx_int_t
ngx_http_copy_pipelined_body(ngx_http_request_t *r)
{
    ngx_buf_t  *buf;

    buf = ngx_http_rb_buf(ngx_http_rb(r));

    if (buf == r->header_in) {
        return NGX_OK;
    }

    return ngx_http_copy_pipelined_header(r, buf->pos, buf->last - buf->pos);
}


static ngx_int_t
ngx_http_write_request_body(ngx_http_request_t *r)
{
    ssize_t                    n;
    ngx_buf_t                 *b;
    ngx_chain_t               *_Nullable cl, *_Nullable ln;
    ngx_temp_file_t           *_Nullable tf;
    ngx_http_request_body_t   *rb;

    rb = ngx_http_rb(r);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http write client request body, bufs %p", rb->bufs);

    if (rb->temp_file == NULL) {
        tf = ngx_http_rb_temp_file_alloc(r->pool);
        if (tf == NULL) {
            return NGX_ERROR;
        }

        ngx_http_rb_temp_file_init(r, tf);

        if (rb->bufs == NULL
            || (!ngx_buf_in_memory(ngx_http_rb_link_buf(rb->bufs))
                && ngx_http_rb_link_buf(rb->bufs)->last_buf))
        {
            /* empty body with r->request_body_in_file_only */

            if (ngx_http_rb_create_temp_file(tf) != NGX_OK) {
                return NGX_ERROR;
            }

            return NGX_OK;
        }
    }

    tf = rb->temp_file;

    if (rb->bufs == NULL || tf == NULL) {
        return NGX_OK;
    }

    n = ngx_http_rb_write_chain(tf, rb->bufs);

    /* TODO: n == 0 or not complete and level event */

    if (n == NGX_ERROR) {
        return NGX_ERROR;
    }

    tf->offset += n;

    /* mark all buffers as written */

    for (cl = rb->bufs; cl; /* void */) {

        b = ngx_http_rb_link_buf(cl);
        ngx_http_rb_buf_consume(b);

        ln = cl;
        cl = cl->next;
        ngx_http_rb_free_link(r, ln);
    }

    ngx_http_rb_set_bufs(r, NULL);

    return NGX_OK;
}


/* ---- discarding the body ---- */


ngx_int_t
ngx_http_discard_request_body(ngx_http_request_t *r)
{
    ssize_t       size;
    ngx_int_t     rc;
    ngx_buf_t    *hi;
    ngx_event_t  *rev;

    if (r != r->main || r->discard_body || r->request_body) {
        return NGX_OK;
    }

#if (NGX_HTTP_V2)
    if (r->stream) {
        r->stream->skip_data = 1;
        return NGX_OK;
    }
#endif

#if (NGX_HTTP_V3)
    if (r->http_version == NGX_HTTP_VERSION_30) {
        return NGX_OK;
    }
#endif

    if (ngx_http_test_expect(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    rev = r->connection->read;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, rev->log, 0, "http set discard body");

    if (rev->timer_set) {
        ngx_safe_del_timer(rev);
    }

    if (r->headers_in.content_length_n <= 0 && !r->headers_in.chunked) {
        return NGX_OK;
    }

    hi = ngx_http_rb_header_in(r);
    size = hi->last - hi->pos;

    if (size || r->headers_in.chunked) {
        rc = ngx_http_discard_header_in(r);

        if (rc != NGX_OK) {
            return rc;
        }

        if (r->headers_in.content_length_n == 0) {
            return NGX_OK;
        }
    }

    rc = ngx_http_read_discarded_request_body(r);

    if (rc == NGX_OK) {
        r->lingering_close = 0;
        return NGX_OK;
    }

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        return rc;
    }

    /* rc == NGX_AGAIN */

    ngx_http_rb_set_read_handler(r, ngx_http_rb_discarded_handler);

    if (ngx_handle_read_event(r->connection->read, 0) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* r is its own main request (tested above) */
    ngx_http_main_ref(r);
    r->discard_body = 1;

    return NGX_OK;
}


void
ngx_http_discarded_request_body_handler(ngx_http_request_t *r)
{
    ngx_int_t                  rc;
    ngx_msec_t                 timer;
    ngx_event_t               *rev;
    ngx_connection_t          *c;
    ngx_http_core_loc_conf_t  *_Static clcf;

    c = r->connection;
    rev = c->read;

    if (rev->timedout) {
        c->timedout = 1;
        c->error = 1;
        ngx_http_finalize_request(r, NGX_ERROR);
        return;
    }

    if (r->lingering_time) {
        timer = (ngx_msec_t) r->lingering_time
                - (ngx_msec_t) ngx_http_rb_time_now();

        if ((ngx_msec_int_t) timer <= 0) {
            r->discard_body = 0;
            r->lingering_close = 0;
            ngx_http_finalize_request(r, NGX_ERROR);
            return;
        }

    } else {
        timer = 0;
    }

    rc = ngx_http_read_discarded_request_body(r);

    if (rc == NGX_OK) {
        r->discard_body = 0;
        r->lingering_close = 0;
        r->lingering_time = 0;
        ngx_http_finalize_request(r, NGX_DONE);
        return;
    }

    c = r->connection;

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        c->error = 1;
        ngx_http_finalize_request(r, NGX_ERROR);
        return;
    }

    /* rc == NGX_AGAIN */

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        c = r->connection;
        c->error = 1;
        ngx_http_finalize_request(r, NGX_ERROR);
        return;
    }

    if (timer) {

        clcf = ngx_http_rb_loc_conf(r);

        timer *= 1000;

        if (timer > clcf->lingering_timeout) {
            timer = clcf->lingering_timeout;
        }

        ngx_safe_add_timer(r->connection->read, timer);
    }
}


static ngx_int_t
ngx_http_read_discarded_request_body(ngx_http_request_t *r)
{
    size_t             size, used, last;
    ssize_t            n;
    ngx_int_t          rc;
    ngx_connection_t  *c;
    u_char             buffer[NGX_HTTP_DISCARD_BUFFER_SIZE];

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http read discarded body");

    /* nginx's stack ngx_buf_t over buffer: pos is used, last is last */
    used = 0;
    last = 0;

    for ( ;; ) {
        if (r->headers_in.content_length_n == 0) {
            break;
        }

        c = r->connection;

        if (!c->read->ready) {
            return NGX_AGAIN;
        }

        size = (size_t) ngx_min(r->headers_in.content_length_n,
                                NGX_HTTP_DISCARD_BUFFER_SIZE);

        n = ngx_safe_connection_recv(c, buffer, size);

        if (n == NGX_ERROR) {
            c->error = 1;
            return NGX_OK;
        }

        if (n == NGX_AGAIN) {
            return NGX_AGAIN;
        }

        if (n == 0) {
            return NGX_OK;
        }

        last = (size_t) n;
        used = 0;

        rc = ngx_http_discard_request_body_filter(r, buffer, last, &used);

        if (rc != NGX_OK) {
            return rc;
        }
    }

    if (used > last) {
        ngx_abort();
    }

    if (ngx_http_copy_pipelined_header(r, buffer + used, last - used)
        != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_http_rb_set_read_handler(r, ngx_http_rb_block_reading);

    return NGX_OK;
}


/*
 * Discards what it can of the n bytes at p; *used is how many it took (all
 * of them unless the body ends inside them). nginx moves b->pos instead.
 */
static ngx_int_t
ngx_http_discard_request_body_filter(ngx_http_request_t *r,
    const u_char *__counted_by(n) p, size_t n, size_t *used)
{
    size_t                     size, off, took;
    ngx_int_t                  rc;
    ngx_http_chunked_t        *chunked;
    ngx_http_request_body_t   *_Nullable rb;
    ngx_http_core_srv_conf_t  *_Static cscf;

    off = 0;

    if (r->headers_in.chunked) {

        rb = r->request_body;

        if (rb == NULL) {

            rb = ngx_http_rb_alloc(r->pool);
            if (rb == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            rb->chunked = ngx_http_rb_chunked_alloc(r->pool);
            if (rb->chunked == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            ngx_http_rb_set(r, rb);
        }

        for ( ;; ) {

            chunked = ngx_http_rb_chunked(ngx_http_rb(r));

            took = 0;
            rc = ngx_http_rb_parse_chunked_bytes(r, chunked, p + off, n - off,
                                                 &took);

            if (took > n - off) {
                ngx_abort();
            }

            off += took;

            if (rc == NGX_OK) {

                /* a chunk has been parsed successfully */

                size = n - off;

                if ((off_t) size > chunked->size) {
                    off += (size_t) chunked->size;
                    chunked->size = 0;

                } else {
                    chunked->size -= size;
                    off = n;
                }

                continue;
            }

            if (rc == NGX_DONE) {

                /* a whole response has been parsed successfully */

                r->headers_in.content_length_n = 0;
                break;
            }

            if (rc == NGX_AGAIN) {

                /* set amount of data we want to see next time */

                cscf = ngx_http_rb_srv_conf(r);

                r->headers_in.content_length_n = ngx_max(chunked->length,
                               (off_t) cscf->large_client_header_buffers.size);
                break;
            }

            /* invalid */

            NGX_SAFE_LOG(NGX_LOG_ERR, r->connection->log, 0,
                          "client sent invalid chunked body");

            *used = off;

            return NGX_HTTP_BAD_REQUEST;
        }

    } else {
        size = n;

        if ((off_t) size > r->headers_in.content_length_n) {
            off = (size_t) r->headers_in.content_length_n;
            r->headers_in.content_length_n = 0;

        } else {
            off = n;
            r->headers_in.content_length_n -= size;
        }
    }

    *used = off;

    return NGX_OK;
}


static ngx_int_t
ngx_http_test_expect(ngx_http_request_t *r)
{
    ngx_int_t   n;
    ngx_str_t  *expect;
    u_char      value[] = "100-continue";

    static const u_char  continue_line[] = "HTTP/1.1 100 Continue" CRLF CRLF;

    if (r->expect_tested
        || r->headers_in.expect == NULL
        || r->http_version < NGX_HTTP_VERSION_11
#if (NGX_HTTP_V2)
        || r->stream != NULL
#endif
#if (NGX_HTTP_V3)
        || r->connection->quic != NULL
#endif
       )
    {
        return NGX_OK;
    }

    r->expect_tested = 1;

    expect = &r->headers_in.expect->value;

    if (expect->len != sizeof("100-continue") - 1
        || ngx_strncasecmp(expect->data, value, sizeof("100-continue") - 1)
           != 0)
    {
        return NGX_OK;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "send 100 Continue");

    n = ngx_safe_connection_send(r->connection, continue_line,
                                 sizeof(continue_line) - 1);

    if (n == sizeof(continue_line) - 1) {
        return NGX_OK;
    }

    /* we assume that such small packet should be send successfully */

    r->connection->error = 1;

    return NGX_ERROR;
}


/* ---- the body filters ---- */


static ngx_int_t
ngx_http_request_body_filter(ngx_http_request_t *r, ngx_uint_t in)
{
    if (r->headers_in.chunked) {
        return ngx_http_request_body_chunked_filter(r, in);

    } else {
        return ngx_http_request_body_length_filter(r, in);
    }
}


/* the buffer the filters were given, read from r (see NGX_HTTP_RB_IN_*) */
static ngx_buf_t *_Nullable
ngx_http_rb_in_buf(const ngx_http_request_t *r, ngx_uint_t in)
{
    if (in == NGX_HTTP_RB_IN_HEADER) {
        return ngx_http_rb_header_in(r);
    }

    if (in == NGX_HTTP_RB_IN_BUF) {
        return ngx_http_rb_buf(ngx_http_rb(r));
    }

    return NULL;
}


static ngx_int_t
ngx_http_request_body_length_filter(ngx_http_request_t *r, ngx_uint_t in)
{
    size_t                     size;
    ngx_buf_t                 *b;
    ngx_buf_t                 *_Nullable ib;
    ngx_chain_t               *_Nullable tl, *_Nullable out,
                              *_Nullable tail;
    ngx_http_request_body_t   *rb;

    rb = ngx_http_rb(r);

    out = NULL;
    tail = NULL;

    if (rb->rest == -1) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http request body content length filter");

        rb->rest = r->headers_in.content_length_n;

        if (rb->rest == 0) {

            tl = ngx_http_rb_get_free_buf(r->pool, rb);
            if (tl == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            b = ngx_http_rb_link_buf(tl);

            b->last_buf = 1;

            out = tl;
            tail = tl;
        }
    }

    ib = ngx_http_rb_in_buf(r, in);

    if (ib && rb->rest != 0) {

        tl = ngx_http_rb_get_free_buf(r->pool, rb);
        if (tl == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        b = ngx_http_rb_link_buf(tl);

        b->temporary = 1;
        b->tag = ngx_http_rb_tag();
        ngx_http_rb_buf_shadow(b, ib);
        b->flush = r->request_body_no_buffering;

        size = ib->last - ib->pos;

        if ((off_t) size < rb->rest) {
            ngx_http_rb_buf_consume(ib);
            rb->rest -= size;

        } else {
            ngx_http_rb_buf_skip(ib, (size_t) rb->rest);
            rb->rest = 0;
            ngx_http_rb_shadow_last(b, ib);
            b->last_buf = 1;
        }

        if (tail) {
            ngx_http_rb_link_append(tail, tl);

        } else {
            out = tl;
        }

        tail = tl;
    }

    return ngx_http_rb_filter_out(r, out);
}


static ngx_int_t
ngx_http_request_body_chunked_filter(ngx_http_request_t *r, ngx_uint_t in)
{
    size_t                     size;
    ngx_int_t                  rc;
    ngx_buf_t                 *_Nullable b, *_Nullable ib;
    ngx_buf_t                 *nb;
    ngx_chain_t               *_Nullable tl, *_Nullable out,
                              *_Nullable tail;
    ngx_http_chunked_t        *chunked;
    ngx_http_request_body_t   *rb;
    ngx_http_core_loc_conf_t  *_Static clcf;
    ngx_http_core_srv_conf_t  *_Static cscf;

    rb = ngx_http_rb(r);

    out = NULL;
    tail = NULL;

    if (rb->rest == -1) {

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http request body chunked filter");

        ngx_http_rb_set_chunked(r, ngx_http_rb_chunked_alloc(r->pool));
        if (rb->chunked == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        cscf = ngx_http_rb_srv_conf(r);

        r->headers_in.content_length_n = 0;
        rb->rest = cscf->large_client_header_buffers.size;
    }

    ib = ngx_http_rb_in_buf(r, in);

    if (ib) {

        b = NULL;

        for ( ;; ) {

            ngx_log_debug7(NGX_LOG_DEBUG_EVENT, r->connection->log, 0,
                           "http body chunked buf "
                           "t:%d f:%d %p, pos %p, size: %z file: %O, size: %O",
                           ib->temporary, ib->in_file,
                           ib->start, ib->pos,
                           ib->last - ib->pos,
                           ib->file_pos,
                           ib->file_last - ib->file_pos);

            chunked = ngx_http_rb_chunked(rb);

            rc = ngx_http_rb_parse_chunked(r, ib, chunked);

            if (rc == NGX_OK) {

                /* a chunk has been parsed successfully */

                clcf = ngx_http_rb_loc_conf(r);

                if (clcf->client_max_body_size
                    && clcf->client_max_body_size
                       - r->headers_in.content_length_n < chunked->size)
                {
                    NGX_SAFE_LOG(NGX_LOG_ERR, r->connection->log, 0,
                                  "client intended to send too large chunked "
                                  "body: %O+%O bytes",
                                  NGX_SAFE_OFF(r->headers_in.content_length_n),
                                  NGX_SAFE_OFF(chunked->size));

                    r->lingering_close = 1;

                    return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
                }

                if (b
                    && chunked->size <= 128
                    && ib->last - ib->pos >= chunked->size)
                {
                    r->headers_in.content_length_n += chunked->size;

                    /*
                     * the chunk's bytes move back to b->last, which is
                     * behind ib->pos in the same buffer (b is a shadow of
                     * ib); nginx copies the short ones byte by byte
                     */

                    size = (size_t) chunked->size;

                    if (size > (size_t) (b->end - b->last)) {
                        ngx_abort();
                    }

                    ngx_memmove(ngx_http_rb_free_space(b), ib->pos, size);
                    ngx_http_rb_buf_grow(b, size);
                    ngx_http_rb_buf_skip(ib, size);
                    chunked->size = 0;

                    continue;
                }

                tl = ngx_http_rb_get_free_buf(r->pool, rb);
                if (tl == NULL) {
                    return NGX_HTTP_INTERNAL_SERVER_ERROR;
                }

                nb = ngx_http_rb_link_buf(tl);

                nb->temporary = 1;
                nb->tag = ngx_http_rb_tag();
                ngx_http_rb_buf_shadow(nb, ib);
                nb->flush = r->request_body_no_buffering;

                if (tail) {
                    ngx_http_rb_link_append(tail, tl);

                } else {
                    out = tl;
                }

                tail = tl;

                size = ib->last - ib->pos;

                if ((off_t) size > chunked->size) {
                    ngx_http_rb_buf_skip(ib, (size_t) chunked->size);
                    r->headers_in.content_length_n += chunked->size;
                    chunked->size = 0;

                } else {
                    chunked->size -= size;
                    r->headers_in.content_length_n += size;
                    ngx_http_rb_buf_consume(ib);
                }

                ngx_http_rb_shadow_last(nb, ib);

                b = nb;

                continue;
            }

            if (rc == NGX_DONE) {

                /* a whole response has been parsed successfully */

                rb->rest = 0;

                tl = ngx_http_rb_get_free_buf(r->pool, rb);
                if (tl == NULL) {
                    return NGX_HTTP_INTERNAL_SERVER_ERROR;
                }

                nb = ngx_http_rb_link_buf(tl);

                nb->last_buf = 1;

                if (tail) {
                    ngx_http_rb_link_append(tail, tl);

                } else {
                    out = tl;
                }

                tail = tl;

                break;
            }

            if (rc == NGX_AGAIN) {

                /* set rb->rest, amount of data we want to see next time */

                cscf = ngx_http_rb_srv_conf(r);

                rb->rest = ngx_max(chunked->length,
                               (off_t) cscf->large_client_header_buffers.size);

                break;
            }

            /* invalid */

            NGX_SAFE_LOG(NGX_LOG_ERR, r->connection->log, 0,
                          "client sent invalid chunked body");

            return NGX_HTTP_BAD_REQUEST;
        }
    }

    return ngx_http_rb_filter_out(r, out);
}


ngx_int_t
ngx_http_request_body_save_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    ngx_buf_t                 *b, *ib;
    ngx_chain_t               *_Nullable cl, *_Nullable tl;
    ngx_chain_t               *_Nullable tail;
    ngx_temp_file_t           *_Nullable tf;
    ngx_http_request_body_t   *rb;

    rb = ngx_http_rb(r);

    tail = NULL;

    for (cl = rb->bufs; cl; cl = cl->next) {
        tail = cl;
    }

    for (cl = in; cl; cl = cl->next) {

        ib = ngx_http_rb_link_buf(cl);

        ngx_log_debug7(NGX_LOG_DEBUG_EVENT, r->connection->log, 0,
                       "http body new buf t:%d f:%d %p, pos %p, size: %z "
                       "file: %O, size: %O",
                       ib->temporary, ib->in_file,
                       ib->start, ib->pos,
                       ib->last - ib->pos,
                       ib->file_pos,
                       ib->file_last - ib->file_pos);

        if (ib->last_buf) {

            if (rb->last_saved) {
                NGX_SAFE_LOG(NGX_LOG_ALERT, r->connection->log, 0,
                              "duplicate last buf in save filter");
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            rb->last_saved = 1;
        }

        tl = ngx_http_rb_alloc_link(r->pool);
        if (tl == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ngx_http_rb_link_set_buf(tl, ib);
        tl->next = NULL;

        if (tail) {
            ngx_http_rb_link_append(tail, tl);

        } else {
            ngx_http_rb_set_bufs(r, tl);
        }

        tail = tl;
    }

    if (r->request_body_no_buffering) {
        return NGX_OK;
    }

    if (rb->rest > 0) {

        if (rb->bufs && rb->buf && rb->buf->last == rb->buf->end
            && ngx_http_write_request_body(r) != NGX_OK)
        {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        return NGX_OK;
    }

    if (!rb->last_saved) {
        return NGX_OK;
    }

    if (rb->temp_file || r->request_body_in_file_only) {

        if (rb->bufs && ngx_http_rb_link_buf(rb->bufs)->in_file) {
            NGX_SAFE_LOG(NGX_LOG_ALERT, r->connection->log, 0,
                          "body already in file");
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        if (ngx_http_write_request_body(r) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        rb = ngx_http_rb(r);
        tf = rb->temp_file;

        if (tf == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        if (tf->file.offset != 0) {

            cl = ngx_http_rb_get_free_buf(r->pool, rb);
            if (cl == NULL) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            b = ngx_http_rb_link_buf(cl);

            b->in_file = 1;
            b->file_last = tf->file.offset;
            ngx_http_rb_buf_set_file(b, tf);

            ngx_http_rb_set_bufs(r, cl);
        }
    }

    return NGX_OK;
}
