/*
 * Typed forms of nginx's untyped idioms, for files built with -fsafe-c.
 *
 * nginx keeps array elements, module confs, cleanup data and event data as
 * void * and finds a queue's element by subtracting an offset. Checked code
 * cannot follow those casts, so each one is done here, once per element type,
 * in a small __unsafe function whose comment says why the cast is right; the
 * code that calls them stays checked. With a plain compiler the annotations
 * are empty (ngx_safe_c.h) and these are ordinary inline functions.
 *
 * Include it with quotes, after ngx_core.h (and ngx_http.h or ngx_mail.h for
 * those parts): the safe build passes src/core with -iquote, so this header is
 * checked as the program's own code rather than trusted as a library's, and
 * its functions carry their signatures' rules to the callers.
 *
 * The NGX_*_OF macros make the functions for one type; use each once per file,
 * at file scope.
 */

#ifndef _NGX_SAFE_TYPES_H_INCLUDED_
#define _NGX_SAFE_TYPES_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_safe_c.h>


/* a plain clang asks for a nullability mark on every pointer of a header that
   has one; Safe C reads an unmarked pointer as non-null */
#ifndef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnullability-completeness"
#endif


/* the made functions may go unused in a file; they are static */
#define NGX_SAFE_FN  static inline __attribute__((unused))

#ifdef __SAFE_C__
/* with ownership checking off some bodies need nothing unsafe */
#define NGX_SAFE_BEGIN                                                        \
    _Pragma("clang diagnostic push")                                          \
    _Pragma("clang diagnostic ignored \"-Wunused-unsafe\"")
#define NGX_SAFE_END  _Pragma("clang diagnostic pop")
#else
#define NGX_SAFE_BEGIN
#define NGX_SAFE_END
#endif


NGX_SAFE_BEGIN


/*
 * ngx_array_t of T. The array was made with size == sizeof(T) (by _create or
 * _init here, or by nginx for a known element type), which _at and _push
 * check, so an elts pointer read as T is T. i is checked against nelts.
 */
#define NGX_ARRAY_OF(name, T)                                                 \
                                                                              \
__unsafe NGX_SAFE_FN ngx_array_t *_Nullable _In_pool __attribute__((malloc))  \
name##_create(ngx_pool_t *pool, ngx_uint_t n)                                 \
{                                                                             \
    return ngx_array_create(pool, n, sizeof(T));                              \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN ngx_int_t                                                \
name##_init(ngx_array_t *a, ngx_pool_t *pool, ngx_uint_t n)                   \
{                                                                             \
    return ngx_array_init(a, pool, n, sizeof(T));                             \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *_In_pool_of(a)                                        \
name##_at(const ngx_array_t *a, ngx_uint_t i)                                 \
{                                                                             \
    if (i >= a->nelts || a->size != sizeof(T)) {                              \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return __unsafe_forge_single(T *,                                         \
               &((T *__unsafe_indexable) a->elts)[i]);                        \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *_Nullable _In_pool_of(a)                              \
name##_push(ngx_array_t *a)                                                   \
{                                                                             \
    if (a->size != sizeof(T)) {                                               \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return __unsafe_forge_single(T *, ngx_array_push(a));                     \
}                                                                             \
                                                                              \
/* all nelts elements, for a loop; an array of a zeroed conf that was never   \
   made (size 0) has none */                                                  \
__unsafe NGX_SAFE_FN T *__bidi_indexable                                      \
name##_elts(const ngx_array_t *a)                                             \
{                                                                             \
    if (a->size != sizeof(T) && (a->size != 0 || a->nelts != 0)) {            \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return __unsafe_forge_bidi_indexable(T *, a->elts, a->nelts * sizeof(T)); \
}


/*
 * ngx_array_t of pointers to T, read and written by value: a T ** would be a
 * pointer to a pointer, which the ownership rules do not follow. Each pointer
 * stored lives at least as long as the array (nginx's arrays of pointers hold
 * configuration blocks of the pool that holds the array).
 */
#define NGX_ARRAY_OF_PTR(name, T)                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name##_get(const ngx_array_t *a, ngx_uint_t i)                                \
{                                                                             \
    if (i >= a->nelts || a->size != sizeof(T *)) {                            \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return ((T **__unsafe_indexable) a->elts)[i];                             \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN ngx_int_t                                                \
name##_append(ngx_array_t *a, T *p)                                           \
{                                                                             \
    T *__single *slot;                                                        \
                                                                              \
    if (a->size != sizeof(T *)) {                                             \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    slot = __unsafe_forge_single(T **, ngx_array_push(a));                    \
    if (slot == NULL) {                                                       \
        return NGX_ERROR;                                                     \
    }                                                                         \
                                                                              \
    *slot = p;                                                                \
                                                                              \
    return NGX_OK;                                                            \
}


/*
 * ngx_list_t of T, made with size == sizeof(T); a part's elts hold its nelts
 * elements of T
 */
#define NGX_LIST_OF(name, T)                                                  \
                                                                              \
__unsafe NGX_SAFE_FN ngx_list_t *_Nullable                                    \
name##_create(ngx_pool_t *pool, ngx_uint_t n)                                 \
{                                                                             \
    return ngx_list_create(pool, n, sizeof(T));                               \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN ngx_int_t                                                \
name##_init(ngx_list_t *l, ngx_pool_t *pool, ngx_uint_t n)                    \
{                                                                             \
    return ngx_list_init(l, pool, n, sizeof(T));                              \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *_Nullable                                             \
name##_push(ngx_list_t *l)                                                    \
{                                                                             \
    if (l->size != sizeof(T)) {                                               \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return __unsafe_forge_single(T *, ngx_list_push(l));                      \
}                                                                             \
                                                                              \
/* the elements of one part; walk the parts with part->next */                \
__unsafe NGX_SAFE_FN T *__bidi_indexable                                      \
name##_part_elts(const ngx_list_t *l, const ngx_list_part_t *part)            \
{                                                                             \
    if (l->size != sizeof(T)) {                                               \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return __unsafe_forge_bidi_indexable(T *, part->elts,                     \
                                         part->nelts * sizeof(T));            \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN ngx_uint_t                                               \
name##_count(const ngx_list_t *l)                                             \
{                                                                             \
    ngx_uint_t              n;                                                \
    const ngx_list_part_t  *part;                                             \
                                                                              \
    n = 0;                                                                    \
                                                                              \
    for (part = &l->part; part; part = part->next) {                          \
        n += part->nelts;                                                     \
    }                                                                         \
                                                                              \
    return n;                                                                 \
}


/* the part after part; the parts are blocks of the list's pool */
__unsafe static inline ngx_list_part_t *_Nullable
ngx_safe_list_next_part(const ngx_list_part_t *part)
{
    return part->next;
}


/*
 * ngx_queue_t links inside T at field. Only _insert_head and _insert_tail
 * here put a link in the queue, and they take a T *, so every link in it is
 * the field of a T and stepping back by offsetof finds that T.
 */
#define NGX_QUEUE_OF(name, T, field)                                          \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name##_data(ngx_queue_t *q)                                                   \
{                                                                             \
    return __unsafe_forge_single(T *,                                         \
        (T *) ((u_char *__unsafe_indexable) q - offsetof(T, field)));         \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void                                                     \
name##_insert_head(ngx_queue_t *h, T *x)                                      \
{                                                                             \
    ngx_queue_insert_head(h, &x->field);                                      \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void                                                     \
name##_insert_tail(ngx_queue_t *h, T *x)                                      \
{                                                                             \
    ngx_queue_insert_tail(h, &x->field);                                      \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void                                                     \
name##_remove(T *x)                                                           \
{                                                                             \
    ngx_queue_remove(&x->field);                                              \
}                                                                             \
                                                                              \
/* null when the queue is empty */                                            \
__unsafe NGX_SAFE_FN T *_Nullable                                             \
name##_first(ngx_queue_t *h)                                                  \
{                                                                             \
    if (ngx_queue_empty(h)) {                                                 \
        return NULL;                                                          \
    }                                                                         \
                                                                              \
    return name##_data(ngx_queue_head(h));                                    \
}                                                                             \
                                                                              \
/* null after the last */                                                     \
__unsafe NGX_SAFE_FN T *_Nullable                                             \
name##_next(ngx_queue_t *h, T *x)                                             \
{                                                                             \
    ngx_queue_t  *q;                                                          \
                                                                              \
    q = ngx_queue_next(&x->field);                                            \
                                                                              \
    return q == ngx_queue_sentinel(h) ? NULL : name##_data(q);                \
}


/*
 * A directive handler's or a conf merge's void *conf: nginx passes each
 * module's handlers only that module's own conf block, made by its create
 * handler, so it is a T. _to_void is the create handler's result.
 */
#define NGX_CONF_OF(name, T)                                                  \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name(void *conf)                                                              \
{                                                                             \
    return conf;                                                              \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void *                                                   \
name##_to_void(T *conf)                                                       \
{                                                                             \
    return __unsafe_forge_single(void *, conf);                               \
}


/*
 * The field a directive sets, at cmd->offset in the module's conf block:
 * the offset is offsetof() of a field of type T in the module's own command
 * table, and conf is that module's conf (as above).
 */
#define NGX_CONF_SLOT_OF(name, T)                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name(void *conf, ngx_command_t *cmd)                                          \
{                                                                             \
    return __unsafe_forge_single(T *,                                         \
               (char *__unsafe_indexable) conf + cmd->offset);                \
}


/* the same for a field that is a pointer, read and set by value */
#define NGX_CONF_SLOT_PTR_OF(name, T)                                         \
                                                                              \
__unsafe NGX_SAFE_FN T *_Nullable                                             \
name##_get(void *conf, ngx_command_t *cmd)                                    \
{                                                                             \
    return *__unsafe_forge_single(T *__single *,                              \
                (char *__unsafe_indexable) conf + cmd->offset);               \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void                                                     \
name##_set(void *conf, ngx_command_t *cmd, T *_Nullable p)                    \
{                                                                             \
    *__unsafe_forge_single(T *__single *,                                     \
         (char *__unsafe_indexable) conf + cmd->offset) = p;                  \
}


/*
 * A pool cleanup with a typed handler: _add allocates a T in the pool for the
 * cleanup's data and sets a handler that passes that data back as T, so the
 * void * nginx keeps is always this T. fn is void fn(T *).
 */
#define NGX_CLEANUP_OF(name, T, fn)                                           \
                                                                              \
__unsafe static void                                                          \
name##_run(void *data)                                                        \
{                                                                             \
    fn((T *) data);                                                           \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *_Nullable _In_pool_of(pool)                           \
name##_add(ngx_pool_t *pool)                                                  \
{                                                                             \
    ngx_pool_cleanup_t  *cln;                                                 \
                                                                              \
    cln = ngx_pool_cleanup_add(pool, sizeof(T));                              \
    if (cln == NULL) {                                                        \
        return NULL;                                                          \
    }                                                                         \
                                                                              \
    cln->handler = name##_run;                                                \
                                                                              \
    return cln->data;                                                         \
}


/*
 * nginx's own file cleanups (ngx_pool_cleanup_file closes fd, and
 * ngx_pool_delete_file also deletes name) take an ngx_pool_cleanup_file_t.
 * cln was made by ngx_pool_cleanup_add(pool, sizeof(ngx_pool_cleanup_file_t)),
 * so its data is one; name is a block of the same pool, which runs its
 * cleanups before it frees its blocks.
 */
__unsafe static inline void
ngx_safe_cleanup_file(ngx_pool_cleanup_t *cln, ngx_uint_t delete_file,
    ngx_fd_t fd, u_char *name, ngx_log_t *log)
{
    ngx_pool_cleanup_file_t  *clnf;

    cln->handler = delete_file ? ngx_pool_delete_file : ngx_pool_cleanup_file;
    clnf = __unsafe_forge_single(ngx_pool_cleanup_file_t *, cln->data);

    clnf->fd = fd;
    clnf->name = name;
    clnf->log = log;
}


/*
 * Strings.
 *
 * nginx keeps a NUL after the len bytes of the names it builds (each is
 * allocated len + 1) and of configuration words; the count of ngx_str_t stops
 * before it. ngx_safe_cstr is that terminated view, for a name built so.
 */
__unsafe static inline const char *__null_terminated
ngx_safe_cstr(const u_char *p)
{
    return __unsafe_forge_null_terminated(const char *, p);
}


/* the same name as bytes up to and including its NUL, to cut it in place */
__unsafe static inline u_char *__bidi_indexable
ngx_safe_cstr_bytes(u_char *p)
{
    return __unsafe_forge_bidi_indexable(u_char *, p, ngx_strlen(p) + 1);
}


/*
 * ngx_str_t has no pool mark, so storing a pool block in one is not followed:
 * data must be a block of the pool that holds s (or of one that outlives it),
 * a string literal, or an array that outlives s. Every caller says which.
 * s is _Unchecked for the same reason: data may be a part of what s holds
 * (s->data + n), which a checked s would refuse next to it.
 */
__unsafe static inline void
ngx_safe_str_set(ngx_str_t *_Unchecked s, u_char *__counted_by(len) data,
    size_t len)
{
    s->len = len;
    s->data = data;
}


/* data is counted by len, so both are stored; shrinking keeps the pointer, so
   nothing moves. A longer len is ignored. s is _Unchecked as in
   ngx_safe_str_set */
__unsafe static inline void
ngx_safe_str_shrink(ngx_str_t *_Unchecked s, size_t len)
{
    if (len <= s->len) {
        s->len = len;
        s->data = s->data;
    }
}


/*
 * ngx_cpymem (ngx_copy): n bytes of src at p, returning the end of the copy.
 * nginx's macro casts memcpy's void * result, which checked code refuses;
 * here the copy and the step are both checked against p's bounds.
 */
static inline u_char *__bidi_indexable
ngx_safe_cpymem(u_char *__bidi_indexable p, const void *__sized_by(n) src,
    size_t n)
{
    ngx_memcpy(p, src, n);

    return p + n;
}


/*
 * b's data, pos..last, as offsets from start. Both are made from start, so
 * they are checked against start..end; a pos made from itself would keep its
 * old pos..last range and trap once last grew past it.
 */
static inline void
ngx_safe_buf_set_data(ngx_buf_t *b, size_t pos, size_t last)
{
    b->pos = b->start + pos;
    b->last = b->start + last;
}


/*
 * A static ngx_str_t: ngx_string("x") in an initializer is a const literal
 * stored in a u_char *, which is refused; the bytes are a static array here.
 */
#define NGX_SAFE_STATIC_STR(name, text)                                       \
    __unsafe static u_char  name##_bytes[] = text;                            \
    __unsafe static ngx_str_t  name = { sizeof(text) - 1, name##_bytes }


/*
 * Conf handler results: NGX_CONF_OK is null, NGX_CONF_ERROR is (void *) -1
 * (not a pointer to anything), and a message is a string literal. nginx only
 * compares the first two and reads the third.
 */
__unsafe static inline char *_Static
ngx_safe_conf_error(void)
{
    return __unsafe_forge_single(char *, NGX_CONF_ERROR);
}


__unsafe static inline char *_Static
ngx_safe_conf_msg(const char *_Static msg)
{
    return __unsafe_forge_single(char *, msg);
}


/*
 * Logs. A pool's, a cycle's and a connection's log live as long as they do;
 * log->action is char * but only read.
 */
__unsafe static inline ngx_log_t *
ngx_safe_pool_log(ngx_pool_t *pool)
{
    return pool->log;
}


__unsafe static inline ngx_log_t *
ngx_safe_cycle_log(ngx_cycle_t *cycle)
{
    return cycle->log;
}


static inline ngx_log_t *
ngx_safe_connection_log(ngx_connection_t *c)
{
    return c->log;
}


/* log is const in the ownership sense: action points at a string literal, so
   the store frees and allocates nothing and ends no borrow of the log's owner */
__unsafe static inline void
ngx_safe_log_set_action(const ngx_log_t *log, const char *_Static action)
{
    ((ngx_log_t *) log)->action = __unsafe_forge_single(char *, action);
}


/* null or a string literal: nginx sets log->action only from literals */
__unsafe static inline const char *__null_terminated _Nullable
ngx_safe_log_action(ngx_log_t *log)
{
    return __unsafe_forge_null_terminated(const char *, log->action);
}


/* log->handler, a function pointer field; h is a function of this program */
__unsafe static inline void
ngx_safe_log_set_handler(ngx_log_t *log, ngx_log_handler_pt _Nullable h)
{
    log->handler = h;
}


/*
 * log->data is whatever the module that set log->handler put there (the http
 * module's log context); only that module's code names its type.
 */
#define NGX_LOG_DATA_OF(name, T)                                              \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name(ngx_log_t *log)                                                          \
{                                                                             \
    return log->data;                                                         \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void                                                     \
name##_set(ngx_log_t *log, T *_Unchecked data)                                \
{                                                                             \
    log->data = data;                                                         \
}


/*
 * The call ngx_open_cached_file says failed: of->failed is one of nginx's *_n
 * names, string literals
 */
__unsafe static inline const char *__null_terminated
ngx_safe_open_file_failed(const ngx_open_file_info_t *of)
{
    return __unsafe_forge_null_terminated(const char *, of->failed);
}


/*
 * Events and connections. A connection's read and write events have the
 * connection as their data (ngx_get_connection sets it); only those events
 * are passed to ngx_safe_event_connection. A connection's data is whatever
 * the module that owns the connection put there: NGX_CONNECTION_DATA_OF names
 * that type, for that module's handlers.
 */
#ifdef _NGX_EVENT_H_INCLUDED_
__unsafe static inline ngx_connection_t *
ngx_safe_event_connection(ngx_event_t *ev)
{
    return ev->data;
}


/*
 * ev->handler. A store into, or a call through, a function pointer field of
 * nginx's own struct has no ownership rule (the field is a library's); here
 * the setter's caller passes a function of this program by name, which the
 * checker matches to ngx_event_handler_pt, and the call runs the handler
 * nginx or this program set.
 */
__unsafe static inline void
ngx_safe_event_set_handler(ngx_event_t *ev, ngx_event_handler_pt h)
{
    ev->handler = h;
}


__unsafe static inline void
ngx_safe_event_call(ngx_event_t *ev)
{
    ev->handler(ev);
}


/* nginx's timers are one global tree, used only by the event loop's thread */
__unsafe static inline void
ngx_safe_add_timer(ngx_event_t *ev, ngx_msec_t timer)
{
    ngx_add_timer(ev, timer);
}


__unsafe static inline void
ngx_safe_del_timer(ngx_event_t *ev)
{
    ngx_del_timer(ev);
}


/* ngx_post_event onto ngx_posted_events, the event loop's queue */
__unsafe static inline void
ngx_safe_post_event(ngx_event_t *ev)
{
    ngx_post_event(ev, &ngx_posted_events);
}


/*
 * The event module's flags and its calls (ngx_event_actions); both are set
 * once when the worker starts, before it handles any event.
 */
static inline ngx_uint_t
ngx_safe_event_flags(void)
{
    __unsafe {
        return ngx_event_flags;
    }
}


__unsafe static inline ngx_int_t
ngx_safe_del_event(ngx_event_t *ev, ngx_int_t event, ngx_uint_t flags)
{
    return ngx_del_event(ev, event, flags);
}


static inline ngx_uint_t
ngx_safe_use_accept_mutex(void)
{
    __unsafe {
        return ngx_use_accept_mutex;
    }
}


/* ngx_terminate or ngx_exiting: set by the signal handler, read between events */
static inline ngx_uint_t
ngx_safe_worker_exiting(void)
{
    __unsafe {
        return ngx_terminate || ngx_exiting;
    }
}
#endif


/* null only once the connection is closed */
static inline ngx_pool_t *_Nullable
ngx_safe_connection_pool(ngx_connection_t *c)
{
    return c->pool;
}


/*
 * c->recv, a function pointer field: the call is checked to pass buf with
 * the size bytes it may read into. c is const: recv and send change only
 * flags of c's events and SSL state and free or allocate nothing c owns, so
 * a buffer of c's pool may be passed with c.
 */
__unsafe static inline ssize_t
ngx_safe_connection_recv(const ngx_connection_t *c,
    u_char *__counted_by(size) buf, size_t size)
{
    return c->recv((ngx_connection_t *) c, buf, size);
}


/* c->send, a function pointer field: the call is checked to pass buf with
   the size bytes it may write from; c is const as for recv */
__unsafe static inline ssize_t
ngx_safe_connection_send(const ngx_connection_t *c,
    const u_char *__counted_by(size) buf, size_t size)
{
    return c->send((ngx_connection_t *) c, (u_char *) buf, size);
}


/* ngx_connection_error takes a char *; text is a string literal it only reads */
__unsafe static inline ngx_int_t
ngx_safe_connection_error(ngx_connection_t *c, ngx_err_t err,
    const char *_Static text)
{
    return ngx_connection_error(c, err, __unsafe_forge_single(char *, text));
}


/*
 * (Plain functions now: the connection and the header are restated in
 * safe-c/types/ngx_core.h, so their fields are checked.)
 * A connection's addresses: the peer's is set when the connection is
 * accepted, the local one by ngx_connection_local_sockaddr, and the PROXY
 * protocol header (null without one) when it is read; all are blocks of the
 * connection's pool.
 */
static inline struct sockaddr *
ngx_safe_connection_sockaddr(const ngx_connection_t *c)
{
    return c->sockaddr;
}


static inline struct sockaddr *
ngx_safe_connection_local_sockaddr(const ngx_connection_t *c)
{
    return c->local_sockaddr;
}


static inline ngx_proxy_protocol_t *_Nullable
ngx_safe_connection_proxy_protocol(const ngx_connection_t *c)
{
    return c->proxy_protocol;
}


#define NGX_CONNECTION_DATA_OF(name, T)                                       \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name(ngx_connection_t *c)                                                     \
{                                                                             \
    return c->data;                                                           \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void                                                     \
name##_set(ngx_connection_t *c, T *_Unchecked data)                           \
{                                                                             \
    c->data = data;                                                           \
}


/*
 * Module confs. r->main_conf, srv_conf and loc_conf (and a mail session's)
 * are void * arrays indexed by each module's ctx_index, holding the module's
 * own conf struct, T; at configuration time the same arrays are in cf->ctx.
 *
 * The module is named by its prefix (ngx_http_core for ngx_http_core_module):
 * a module is a global that any thread may change, named only inside
 * __unsafe, and a name passed in as a macro argument counts as outside the
 * __unsafe function the macro makes, while one the macro pastes does not.
 */
#ifdef _NGX_HTTP_H_INCLUDED_

#define NGX_HTTP_CONF_OF(name, T, prefix, kind)                               \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name(ngx_http_request_t *r)                                                   \
{                                                                             \
    return ((void **__unsafe_indexable) r->kind##_conf)                       \
               [(prefix##_module).ctx_index];                                 \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name##_cf(ngx_conf_t *cf)                                                     \
{                                                                             \
    return ((void **__unsafe_indexable)                                       \
               ((ngx_http_conf_ctx_t *) cf->ctx)->kind##_conf)                \
               [(prefix##_module).ctx_index];                                 \
}                                                                             \
                                                                              \
/* the same from an http conf ctx, a server's (hc->conf_ctx, cscf->ctx) */   \
__unsafe NGX_SAFE_FN T *                                                      \
name##_ctx(ngx_http_conf_ctx_t *ctx)                                          \
{                                                                             \
    return ((void **__unsafe_indexable) ctx->kind##_conf)                     \
               [(prefix##_module).ctx_index];                                 \
}


/*
 * A location's content handler. Storing a function into a field of
 * nginx's own struct is refused (the field's type is not known to the
 * ownership rules); h is a function of this program, passed by name.
 */
__unsafe static inline void
ngx_safe_http_set_content_handler(ngx_http_core_loc_conf_t *clcf,
    ngx_http_handler_pt h)
{
    clcf->handler = h;
}


/*
 * A request's read and write event handlers, function pointer fields: set
 * from functions of this program passed by name, and called as nginx does.
 */
__unsafe static inline void
ngx_safe_http_set_read_event_handler(ngx_http_request_t *r,
    ngx_http_event_handler_pt h)
{
    r->read_event_handler = h;
}


__unsafe static inline void
ngx_safe_http_set_write_event_handler(ngx_http_request_t *r,
    ngx_http_event_handler_pt h)
{
    r->write_event_handler = h;
}


__unsafe static inline void
ngx_safe_http_read_event(ngx_http_request_t *r)
{
    r->read_event_handler(r);
}


__unsafe static inline void
ngx_safe_http_write_event(ngx_http_request_t *r)
{
    r->write_event_handler(r);
}


/* a request made by ngx_http_alloc_request always has one; a fake one may not */
static inline ngx_uint_t
ngx_safe_http_has_write_event_handler(ngx_http_request_t *r)
{
    return r->write_event_handler != NULL;
}


/* the request's connection, and its log, live as long as the request */
static inline ngx_log_t *
ngx_safe_request_log(ngx_http_request_t *r)
{
    return r->connection->log;
}


/* ngx_http_core_module's confs, which most http files read */
NGX_HTTP_CONF_OF(ngx_safe_http_core_main_conf, ngx_http_core_main_conf_t,
                 ngx_http_core, main)
NGX_HTTP_CONF_OF(ngx_safe_http_core_srv_conf, ngx_http_core_srv_conf_t,
                 ngx_http_core, srv)
NGX_HTTP_CONF_OF(ngx_safe_http_core_loc_conf, ngx_http_core_loc_conf_t,
                 ngx_http_core, loc)


/*
 * Header lists. r->headers_in.headers, headers_out.headers and
 * headers_out.trailers are lists of ngx_table_elt_t (ngx_list_init with
 * sizeof(ngx_table_elt_t) in ngx_http_request.c, ngx_http_upstream.c and the
 * subrequest code); only parts of those are passed here.
 */
__unsafe static inline ngx_table_elt_t *__bidi_indexable
ngx_safe_header_part_elts(const ngx_list_part_t *part)
{
    return __unsafe_forge_bidi_indexable(ngx_table_elt_t *, part->elts,
                                         part->nelts * sizeof(ngx_table_elt_t));
}


/* the next header of the same name; nginx links them as it reads them */
static inline ngx_table_elt_t *_Nullable
ngx_safe_header_next(const ngx_table_elt_t *h)
{
    return h->next;
}


/*
 * A variable's value. len is a bit-field, which a bound cannot name, so data
 * is _Unchecked (safe-c/types/ngx_core.h): it is set here only together with
 * a len that data has, and read back bounded by that len. The len is cut to
 * its 28 bits as nginx's own assignment does; a shorter len stays in bounds.
 */
static inline void
ngx_safe_var_set(ngx_variable_value_t *v, u_char *__counted_by(len) data,
    size_t len)
{
    v->len = len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    v->data = data;
}


/*
 * A value of its own in pool: it holds only the _Unchecked data, nothing a
 * pool block may not hold.
 */
__unsafe static inline ngx_variable_value_t *_Nullable
ngx_safe_var_alloc(ngx_pool_t *pool)
{
    return ngx_palloc(pool, sizeof(ngx_variable_value_t));
}


/*
 * The same for read-only bytes, such as a string literal, which nginx keeps
 * in the same u_char *; nothing writes through a value's data (a set handler
 * copies the pointer into a string that is read, as nginx does).
 */
__unsafe static inline void
ngx_safe_var_set_const(ngx_variable_value_t *v,
    const u_char *__counted_by(len) data, size_t len)
{
    ngx_safe_var_set(v, __unsafe_forge_bidi_indexable(u_char *, data, len),
                     len);
}


/* a string literal; "" text "" refuses anything else */
#define ngx_safe_var_set_text(v, text)                                        \
    ngx_safe_var_set_const(v, (const u_char *) "" text "",                    \
                           sizeof(text) - 1)


/* the value's len bytes; a not found or unset value has none */
__unsafe static inline u_char *__bidi_indexable
ngx_safe_var_data(const ngx_variable_value_t *v)
{
    if (v->data == NULL) {
        return NULL;
    }

    return __unsafe_forge_bidi_indexable(u_char *, v->data, v->len);
}


/*
 * The value as a string, its bytes not copied (s borrows them, as nginx's set
 * handlers do; see ngx_safe_str_set). A value with no data is empty.
 */
static inline void
ngx_safe_var_to_str(const ngx_variable_value_t *v, ngx_str_t *s)
{
    u_char  *data;

    data = ngx_safe_var_data(v);

    ngx_safe_str_set(s, data, data ? v->len : 0);
}


/*
 * A variable's handlers are function pointer fields of nginx's struct, which
 * checked code can neither store into nor call through; a handler passed in
 * here is a function of this program named at the call, or one copied from
 * another variable.
 */
__unsafe static inline ngx_int_t
ngx_safe_http_variable_get(const ngx_http_variable_t *v, ngx_http_request_t *r,
    ngx_http_variable_value_t *vv, uintptr_t data)
{
    return v->get_handler(r, vv, data);
}


__unsafe static inline ngx_uint_t
ngx_safe_http_variable_has_get(const ngx_http_variable_t *v)
{
    return v->get_handler != NULL;
}


__unsafe static inline void
ngx_safe_http_variable_set_get(ngx_http_variable_t *v,
    ngx_http_get_variable_pt _Nullable h)
{
    v->get_handler = h;
}


__unsafe static inline void
ngx_safe_http_variable_set_set(ngx_http_variable_t *v,
    ngx_http_set_variable_pt _Nullable h)
{
    v->set_handler = h;
}



__unsafe static inline void
ngx_safe_http_variable_copy_get(ngx_http_variable_t *dst,
    const ngx_http_variable_t *src)
{
    dst->get_handler = src->get_handler;
}


/*
 * A prefix variable's get handler ($http_*, $cookie_*, $arg_*) is passed the
 * whole name as data, the address of an ngx_str_t: ngx_http_get_variable
 * passes the name it was given and ngx_http_variables_init_vars the indexed
 * variable's own name, and both outlive the call; the result is tied to r,
 * as the handler that reads it runs for r.
 */
__unsafe static inline ngx_str_t *
ngx_safe_http_variable_name(ngx_http_request_t *r, uintptr_t data)
{
    return __unsafe_forge_single(ngx_str_t *, data);
}


/*
 * The cycle that serves r: a worker keeps its cycle (a reload starts new
 * workers), and a cycle outlives its connections.
 */
__unsafe static inline ngx_cycle_t *
ngx_safe_http_request_cycle(ngx_http_request_t *r)
{
    return (ngx_cycle_t *) ngx_cycle;
}
#endif


/*
 * A field of type T at offset in a struct S, for tables that name a field by
 * offsetof (nginx's variables do, in their data). The offset is checked to
 * lie inside S; that the field there is a T is the table's offsetof.
 */
#define NGX_FIELD_AT_OF(name, S, T)                                           \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name(S *s, uintptr_t offset)                                                  \
{                                                                             \
    if (offset > sizeof(S) - sizeof(T)) {                                     \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return __unsafe_forge_single(T *, (char *__unsafe_indexable) s + offset); \
}


/* the same for a field that is a pointer, read by value */
#define NGX_FIELD_AT_PTR_OF(name, S, T)                                       \
                                                                              \
__unsafe NGX_SAFE_FN T *_Nullable                                             \
name(S *s, uintptr_t offset)                                                  \
{                                                                             \
    if (offset > sizeof(S) - sizeof(T *)) {                                   \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    return *__unsafe_forge_single(T *__single *,                              \
                (char *__unsafe_indexable) s + offset);                       \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN void                                                     \
name##_set(S *s, uintptr_t offset, T *_Nullable v)                            \
{                                                                             \
    if (offset > sizeof(S) - sizeof(T *)) {                                   \
        ngx_abort();                                                          \
    }                                                                         \
                                                                              \
    *__unsafe_forge_single(T *__single *,                                     \
        (char *__unsafe_indexable) s + offset) = v;                           \
}


/* nginx's globals that only the event loop's thread changes (the cached
   time, the pid) */
__unsafe static inline ngx_time_t
ngx_safe_timeofday(void)
{
    return *ngx_timeofday();
}


static inline ngx_msec_t
ngx_safe_current_msec(void)
{
    __unsafe {
        return ngx_current_msec;
    }
}


static inline ngx_pid_t
ngx_safe_pid(void)
{
    __unsafe {
        return ngx_pid;
    }
}


/*
 * The cached log times point into slots that ngx_time_update rewrites; copy
 * the bytes before the next event. The strings are volatile, read a field at
 * a time (ClangIR cannot copy a volatile struct).
 */
__unsafe static inline ngx_str_t
ngx_safe_cached_str(const volatile ngx_str_t *v)
{
    size_t      len;
    ngx_str_t   s;

    len = v->len;

    s.len = len;
    s.data = __unsafe_forge_bidi_indexable(u_char *, v->data, len);

    return s;
}


static inline ngx_str_t
ngx_safe_cached_http_log_time(void)
{
    __unsafe {
        return ngx_safe_cached_str(&ngx_cached_http_log_time);
    }
}


static inline ngx_str_t
ngx_safe_cached_http_log_iso8601(void)
{
    __unsafe {
        return ngx_safe_cached_str(&ngx_cached_http_log_iso8601);
    }
}


/*
 * A connection's address by family: nginx allocates each sockaddr with the
 * socklen of its family (ngx_event_accept, ngx_connection_local_sockaddr),
 * so one whose sa_family is AF_INET (AF_INET6) is a whole sockaddr_in
 * (sockaddr_in6). The family is checked here.
 */
__unsafe static inline struct sockaddr_in *
ngx_safe_sockaddr_in(struct sockaddr *sa)
{
    if (sa->sa_family != AF_INET) {
        ngx_abort();
    }

    return __unsafe_forge_single(struct sockaddr_in *, sa);
}


/* the 4 bytes of sin's address, in network order */
__unsafe static inline u_char *__bidi_indexable
ngx_safe_sockaddr_in_bytes(struct sockaddr_in *sin)
{
    return __unsafe_forge_bidi_indexable(u_char *, &sin->sin_addr,
                                         sizeof(in_addr_t));
}


#if (NGX_HAVE_INET6)
__unsafe static inline struct sockaddr_in6 *
ngx_safe_sockaddr_in6(struct sockaddr *sa)
{
    if (sa->sa_family != AF_INET6) {
        ngx_abort();
    }

    return __unsafe_forge_single(struct sockaddr_in6 *, sa);
}
#endif


/* random(), seeded per worker by ngx_worker_process_init; a worker's events
   run on one thread */
static inline long
ngx_safe_random(void)
{
    __unsafe {
        return ngx_random();
    }
}


#ifdef _NGX_MAIL_H_INCLUDED_

#define NGX_MAIL_CONF_OF(name, T, prefix, kind)                               \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name(const ngx_mail_session_t *s)                                             \
{                                                                             \
    return ((void **__unsafe_indexable) s->kind##_conf)                       \
               [(prefix##_module).ctx_index];                                 \
}                                                                             \
                                                                              \
__unsafe NGX_SAFE_FN T *                                                      \
name##_cf(ngx_conf_t *cf)                                                     \
{                                                                             \
    return ((void **__unsafe_indexable)                                       \
               ((ngx_mail_conf_ctx_t *) cf->ctx)->kind##_conf)                \
               [(prefix##_module).ctx_index];                                 \
}


/* a mail connection's data is its session (ngx_mail_init_connection) */
NGX_CONNECTION_DATA_OF(ngx_safe_mail_session, ngx_mail_session_t)

#endif


/* the arrays nginx keeps of its own types */
NGX_ARRAY_OF(ngx_safe_str_array, ngx_str_t)
NGX_ARRAY_OF(ngx_safe_table_elt_array, ngx_table_elt_t)
NGX_ARRAY_OF(ngx_safe_keyval_array, ngx_keyval_t)


/* a directive's words: cf->args is an array of ngx_str_t */
static inline ngx_str_t *__bidi_indexable
ngx_safe_conf_args(ngx_conf_t *cf)
{
    return ngx_safe_str_array_elts(cf->args);
}


/* the slots nginx's own ngx_conf_set_*_slot set */
NGX_CONF_SLOT_OF(ngx_safe_conf_uint, ngx_uint_t)
NGX_CONF_SLOT_OF(ngx_safe_conf_flag, ngx_flag_t)
NGX_CONF_SLOT_OF(ngx_safe_conf_size, size_t)
NGX_CONF_SLOT_OF(ngx_safe_conf_msec, ngx_msec_t)
NGX_CONF_SLOT_OF(ngx_safe_conf_str, ngx_str_t)


NGX_SAFE_END


#ifndef __SAFE_C__
#pragma clang diagnostic pop
#endif


#endif /* _NGX_SAFE_TYPES_H_INCLUDED_ */
