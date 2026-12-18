/*
 * Typed logging for files built with -fsafe-c.
 *
 * ngx_log_error is variadic and reads each argument by nginx's own format
 * codes (%V reads an ngx_str_t *, %s a char *), which no checker can match to
 * what was passed. Here each argument carries a tag saying what it is:
 *
 *     NGX_SAFE_LOG(NGX_LOG_ERR, log, 0, "bad \"%V\" at %ui",
 *                  NGX_SAFE_STR(&name), NGX_SAFE_UINT(n));
 *
 * The format must be a string literal. ngx_safe_log.c checks each conversion
 * against its argument's tag at run time and formats it with the C type that
 * conversion reads; on a mismatch it logs a fixed alert and formats nothing,
 * so a wrong type is never read. The text that reaches the log is the same as
 * ngx_log_error's.
 */

#ifndef _NGX_SAFE_LOG_H_INCLUDED_
#define _NGX_SAFE_LOG_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_safe_c.h>


/* a plain clang asks for a nullability mark on every pointer of a header that
   has one; Safe C reads an unmarked pointer as non-null */
#ifndef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnullability-completeness"
#endif


/* one per C type a conversion reads; the comment is the conversion */
typedef enum {
    NGX_SAFE_ARG_NONE = 0,  /* leads every argument list */
    NGX_SAFE_ARG_STR,       /* %V   ngx_str_t * */
    NGX_SAFE_ARG_CSTR,      /* %s   NUL-terminated */
    NGX_SAFE_ARG_BYTES,     /* %*s  length and bytes */
    NGX_SAFE_ARG_INT,       /* %i   ngx_int_t */
    NGX_SAFE_ARG_UINT,      /* %ui  ngx_uint_t */
    NGX_SAFE_ARG_CINT,      /* %d   int */
    NGX_SAFE_ARG_CUINT,     /* %ud  unsigned int */
    NGX_SAFE_ARG_INT32,     /* %D   int32_t */
    NGX_SAFE_ARG_UINT32,    /* %uD  uint32_t */
    NGX_SAFE_ARG_INT64,     /* %L   int64_t */
    NGX_SAFE_ARG_UINT64,    /* %uL  uint64_t */
    NGX_SAFE_ARG_SSIZE,     /* %z   ssize_t */
    NGX_SAFE_ARG_SIZE,      /* %uz  size_t */
    NGX_SAFE_ARG_OFF,       /* %O   off_t */
    NGX_SAFE_ARG_TIME,      /* %T   time_t */
    NGX_SAFE_ARG_MSEC,      /* %M   ngx_msec_t */
    NGX_SAFE_ARG_PID,       /* %P   ngx_pid_t */
    NGX_SAFE_ARG_ATOMIC,    /* %A   ngx_atomic_int_t */
    NGX_SAFE_ARG_UATOMIC,   /* %uA  ngx_atomic_uint_t */
    NGX_SAFE_ARG_LONG,      /* %l   long */
    NGX_SAFE_ARG_ULONG      /* %ul  unsigned long */
} ngx_safe_arg_kind_e;


/*
 * One argument. A pointer is kept as its address: an argument list lives
 * only in the statement the macros below make, the call keeps none of it,
 * and only ngx_safe_put in ngx_safe_log.c turns an address back into the
 * pointer its tag says. What the pointer must be (a string, n bytes) is
 * checked where the argument is made, by the parameters of the functions
 * below. (An address and not an '_Unchecked' pointer: a local array of
 * structs holding a pointer, brace initialized, is refused with ownership
 * on; see safe-c/README.md.)
 */
typedef struct {
    ngx_safe_arg_kind_e  kind;
    uintptr_t            p;
    size_t               len;
    int64_t              i;
    uint64_t             u;
} ngx_safe_arg_t;


static inline uintptr_t
ngx_safe_arg_str_(const ngx_str_t *s)
{
    return (uintptr_t) s;
}


static inline uintptr_t
ngx_safe_arg_cstr_(const char *__null_terminated s)
{
    return (uintptr_t) s;
}


static inline uintptr_t
ngx_safe_arg_bytes_(const u_char *__counted_by(n) p, size_t n)
{
    return (uintptr_t) p;
}



/*
 * A _Static string, such as ngx_temp_file_t's warn: _Static points at a
 * string literal or a global, and only use it for one that holds literals,
 * which end in a NUL
 */
static inline uintptr_t
ngx_safe_arg_static_(const char *__single _Static s)
{
    return (uintptr_t) s;
}


/* each value is cast to the C type its conversion reads */
#define NGX_SAFE_ARG_I_(k, T, v)                                              \
    { .kind = (k), .i = (T) (v) }
#define NGX_SAFE_ARG_U_(k, T, v)                                              \
    { .kind = (k), .u = (T) (v) }

#define NGX_SAFE_STR(s)                                                       \
    { .kind = NGX_SAFE_ARG_STR, .p = ngx_safe_arg_str_(s) }
#define NGX_SAFE_CSTR(s)                                                      \
    { .kind = NGX_SAFE_ARG_CSTR, .p = ngx_safe_arg_cstr_(s) }
#define NGX_SAFE_STATIC_CSTR(s)                                               \
    { .kind = NGX_SAFE_ARG_CSTR, .p = ngx_safe_arg_static_(s) }
#define NGX_SAFE_BYTES(b, n)                                                  \
    { .kind = NGX_SAFE_ARG_BYTES, .p = ngx_safe_arg_bytes_(b, n), .len = (n) }


#define NGX_SAFE_INT(v)     NGX_SAFE_ARG_I_(NGX_SAFE_ARG_INT, ngx_int_t, v)
#define NGX_SAFE_UINT(v)    NGX_SAFE_ARG_U_(NGX_SAFE_ARG_UINT, ngx_uint_t, v)
#define NGX_SAFE_CINT(v)    NGX_SAFE_ARG_I_(NGX_SAFE_ARG_CINT, int, v)
#define NGX_SAFE_CUINT(v)   NGX_SAFE_ARG_U_(NGX_SAFE_ARG_CUINT, unsigned int, v)
#define NGX_SAFE_INT32(v)   NGX_SAFE_ARG_I_(NGX_SAFE_ARG_INT32, int32_t, v)
#define NGX_SAFE_UINT32(v)  NGX_SAFE_ARG_U_(NGX_SAFE_ARG_UINT32, uint32_t, v)
#define NGX_SAFE_INT64(v)   NGX_SAFE_ARG_I_(NGX_SAFE_ARG_INT64, int64_t, v)
#define NGX_SAFE_UINT64(v)  NGX_SAFE_ARG_U_(NGX_SAFE_ARG_UINT64, uint64_t, v)
#define NGX_SAFE_SSIZE(v)   NGX_SAFE_ARG_I_(NGX_SAFE_ARG_SSIZE, ssize_t, v)
#define NGX_SAFE_SIZE(v)    NGX_SAFE_ARG_U_(NGX_SAFE_ARG_SIZE, size_t, v)
#define NGX_SAFE_OFF(v)     NGX_SAFE_ARG_I_(NGX_SAFE_ARG_OFF, off_t, v)
#define NGX_SAFE_TIME(v)    NGX_SAFE_ARG_I_(NGX_SAFE_ARG_TIME, time_t, v)
#define NGX_SAFE_MSEC(v)    NGX_SAFE_ARG_U_(NGX_SAFE_ARG_MSEC, ngx_msec_t, v)
#define NGX_SAFE_PID(v)     NGX_SAFE_ARG_I_(NGX_SAFE_ARG_PID, ngx_pid_t, v)
#define NGX_SAFE_ATOMIC(v)  NGX_SAFE_ARG_I_(NGX_SAFE_ARG_ATOMIC, ngx_atomic_int_t, v)
#define NGX_SAFE_LONG(v)    NGX_SAFE_ARG_I_(NGX_SAFE_ARG_LONG, long, v)
#define NGX_SAFE_ULONG(v)   NGX_SAFE_ARG_U_(NGX_SAFE_ARG_ULONG, unsigned long, v)
#define NGX_SAFE_UATOMIC(v) NGX_SAFE_ARG_U_(NGX_SAFE_ARG_UATOMIC, ngx_atomic_uint_t, v)



void ngx_safe_log_args(ngx_uint_t level, const ngx_log_t *log, ngx_err_t err,
    const char *__null_terminated fmt,
    const ngx_safe_arg_t *__counted_by(n) args, size_t n);
void ngx_safe_conf_log_args(ngx_uint_t level, ngx_conf_t *cf, ngx_err_t err,
    const char *__null_terminated fmt,
    const ngx_safe_arg_t *__counted_by(n) args, size_t n);
size_t ngx_safe_snprintf_args(u_char *__counted_by(max) buf, size_t max,
    const char *__null_terminated fmt,
    const ngx_safe_arg_t *__counted_by(n) args, size_t n);


/*
 * The list starts with a NONE so that a call with no arguments is not an
 * empty array. Each call passes "" fmt "", which refuses a format that is
 * not a string literal. An argument with a side effect (NGX_SAFE_CSTR(f(x)))
 * is fine: each one fills its own element, so the order the elements are
 * made in does not matter, which is what the bounds warning is about.
 */
#ifdef __SAFE_C__
#define NGX_SAFE_ARGS_(...)                                                   \
    _Pragma("clang diagnostic push")                                          \
    _Pragma("clang diagnostic ignored \"-Wbounds-attributes-init-list-side-effect\"") \
    const ngx_safe_arg_t  ngx_safe_args_[] = {                                \
        { .kind = NGX_SAFE_ARG_NONE }, ##__VA_ARGS__                          \
    };                                                                        \
    _Pragma("clang diagnostic pop")
#else
#define NGX_SAFE_ARGS_(...)                                                   \
    const ngx_safe_arg_t  ngx_safe_args_[] = {                                \
        { .kind = NGX_SAFE_ARG_NONE }, ##__VA_ARGS__                          \
    }
#endif

#define NGX_SAFE_NARGS_  (sizeof(ngx_safe_args_) / sizeof(ngx_safe_args_[0]))


/* as ngx_log_error: nothing is formatted below the log's level */
#define NGX_SAFE_LOG(level, log, err, fmt, ...)                               \
    do {                                                                      \
        if ((log)->log_level >= (level)) {                                    \
            NGX_SAFE_ARGS_(__VA_ARGS__);                                      \
            ngx_safe_log_args(level, log, err, "" fmt "", ngx_safe_args_,     \
                              NGX_SAFE_NARGS_);                               \
        }                                                                     \
    } while (0)



/*
 * The same with a format from a table of string literals (a message id picks
 * it): the run-time match does not need the format to be a literal, the
 * literal is only so a format is seen where it is used.
 */
#define NGX_SAFE_LOG_TABLE(level, log, err, fmt, ...)                         \
    do {                                                                      \
        if ((log)->log_level >= (level)) {                                    \
            NGX_SAFE_ARGS_(__VA_ARGS__);                                      \
            ngx_safe_log_args(level, log, err, fmt, ngx_safe_args_,           \
                              NGX_SAFE_NARGS_);                               \
        }                                                                     \
    } while (0)


/* as ngx_conf_log_error: the message ends with the file and line */
#define NGX_SAFE_CONF_LOG(level, cf, err, fmt, ...)                           \
    do {                                                                      \
        NGX_SAFE_ARGS_(__VA_ARGS__);                                          \
        ngx_safe_conf_log_args(level, cf, err, "" fmt "", ngx_safe_args_,     \
                               NGX_SAFE_NARGS_);                              \
    } while (0)


/* as ngx_log_debug: only in a --with-debug build */
#if (NGX_DEBUG)
#define NGX_SAFE_LOG_DEBUG(mask, log, err, fmt, ...)                          \
    do {                                                                      \
        if ((log)->log_level & (mask)) {                                      \
            NGX_SAFE_ARGS_(__VA_ARGS__);                                      \
            ngx_safe_log_args(NGX_LOG_DEBUG, log, err, "" fmt "",             \
                              ngx_safe_args_, NGX_SAFE_NARGS_);               \
        }                                                                     \
    } while (0)
#else
#define NGX_SAFE_LOG_DEBUG(mask, log, err, fmt, ...)
#endif


/*
 * As ngx_snprintf into the max bytes at buf; *len is set to the bytes
 * written. On a mismatch *len is 0.
 */
#define NGX_SAFE_SNPRINTF(len, buf, max, fmt, ...)                            \
    do {                                                                      \
        NGX_SAFE_ARGS_(__VA_ARGS__);                                          \
        *(len) = ngx_safe_snprintf_args(buf, max, "" fmt "", ngx_safe_args_,  \
                                        NGX_SAFE_NARGS_);                     \
    } while (0)


#ifndef __SAFE_C__
#pragma clang diagnostic pop
#endif


#endif /* _NGX_SAFE_LOG_H_INCLUDED_ */
