
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_safe_c.h>
#include "ngx_safe_types.h"
#include "ngx_safe_log.h"


static ngx_int_t ngx_test_full_name(ngx_str_t *name);
static ngx_int_t ngx_file_add_path(ngx_conf_t *cf, ngx_path_t *path);
static ngx_int_t ngx_file_init_path(ngx_conf_t *cf, ngx_path_t *path);

/*
 * ngx_temp_number and ngx_random_number are defined in ngx_cycle.c: Safe C
 * has no rule for a global pointer that changes
 */


/*
 * Safe C: the typed forms of nginx's arrays, conf slots, cleanups, strings
 * and logs are in ngx_safe_types.h and ngx_safe_log.h. What is left for this
 * file is in the small __unsafe functions below, each with the reason: libc
 * and OS calls with no contract, an atomic in shared memory, and calls
 * through ngx_tree_ctx_t's handler fields. -Wunused-unsafe is off for them:
 * with ownership checking off some bodies need nothing unsafe.
 */

/* cycle->paths is an array of ngx_path_t pointers */
NGX_ARRAY_OF_PTR(ngx_file_paths, ngx_path_t)

/* a path directive's field in its module's conf is an ngx_path_t * */
NGX_CONF_SLOT_PTR_OF(ngx_file_conf_path, ngx_path_t)

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif

/* chown() has no ownership contract in safecc; it keeps nothing */
__unsafe static int
ngx_file_chown(const char *__null_terminated name, ngx_uid_t user)
{
    return chown(name, user, -1);
}


/* chmod() has no ownership contract in safecc; it keeps nothing */
__unsafe static int
ngx_file_chmod(const char *__null_terminated name, ngx_uint_t access)
{
    return ngx_change_file_access(name, access);
}


/*
 * stat() writes one ngx_file_info_t and keeps nothing; the block is for the
 * bounds checks, which have no contract for stat (ownership has one)
 */
static int
ngx_file_stat(const char *__null_terminated name, ngx_file_info_t *fi)
{
    int  rc;

    __unsafe {
        rc = ngx_file_info(name, fi);
    }

    return rc;
}


/*
 * ngx_temp_number points at an ngx_atomic_t (in shared memory once
 * ngx_event_module_init runs), and nginx's atomics are compiler builtins;
 * the master sets ngx_random_number there before any worker starts
 */
__unsafe static ngx_atomic_uint_t
ngx_temp_number_add(ngx_uint_t collision, ngx_atomic_uint_t *add)
{
    *add = collision ? ngx_random_number : 1;

    return ngx_atomic_fetch_add(ngx_temp_number, *add);
}


/* the log of the rename's caller outlives the copy */
__unsafe static void
ngx_file_copy_set_log(ngx_copy_file_t *cf, ngx_log_t *log)
{
    cf->log = log;
}


/* write() through nginx's inline wrapper, which has no ownership contract */
__unsafe static ssize_t
ngx_file_write_fd(ngx_fd_t fd, char *__counted_by(n) buf, size_t n)
{
    return ngx_write_fd(fd, buf, n);
}


/*
 * the entry readdir() returned: struct dirent is the C library's, and its
 * name is namelen bytes and a NUL, in an array that may be longer
 */
__unsafe static size_t
ngx_file_de_namelen(ngx_dir_t *dir)
{
    return ngx_de_namelen(dir);
}


__unsafe static u_char *__bidi_indexable
ngx_file_de_name(ngx_dir_t *dir)
{
    return __unsafe_forge_bidi_indexable(u_char *, ngx_de_name(dir),
                                         ngx_de_namelen(dir) + 1);
}


typedef enum {
    NGX_FILE_TREE_FILE = 0,
    NGX_FILE_TREE_PRE,
    NGX_FILE_TREE_POST,
    NGX_FILE_TREE_SPEC
} ngx_file_tree_handler_e;


/*
 * a call through one of ngx_tree_ctx_t's handler fields; the ownership rules
 * do not follow calls through a field of a function pointer type with a
 * struct parameter. The handlers are the module's functions, which keep
 * neither ctx nor name.
 */
__unsafe static ngx_int_t
ngx_walk_tree_call(ngx_tree_ctx_t *ctx, ngx_file_tree_handler_e which,
    ngx_str_t *name)
{
    switch (which) {
    case NGX_FILE_TREE_FILE:
        return ctx->file_handler(ctx, name);
    case NGX_FILE_TREE_PRE:
        return ctx->pre_tree_handler(ctx, name);
    case NGX_FILE_TREE_POST:
        return ctx->post_tree_handler(ctx, name);
    default:
        return ctx->spec_handler(ctx, name);
    }
}


/* closedir() frees the DIR that ngx_open_dir opened; DIR is the C library's */
__unsafe static ngx_int_t
ngx_file_close_dir(ngx_dir_t *dir)
{
    return ngx_close_dir(dir);
}


/* stat() of the entry, through nginx's inline wrapper, which keeps nothing */
__unsafe static ngx_int_t
ngx_file_de_info(u_char *name, ngx_dir_t *dir)
{
    return ngx_de_info(name, dir);
}


/*
 * a path is a block of the configuration pool; the strings it points at
 * are configuration strings (blocks of that pool, or literals), which it
 * never frees
 */
__unsafe static ngx_path_t *_Nullable
ngx_file_path_alloc(ngx_conf_t *cf)
{
    return ngx_pcalloc(cf->pool, sizeof(ngx_path_t));
}


/*
 * the handler's type declares prev nonnull, but it is null at the top
 * level; prev is the level above's data, which it still holds
 */
__unsafe static ngx_int_t
ngx_walk_tree_init(ngx_tree_ctx_t *ctx, void *data,
    void *_Unchecked _Nullable prev)
{
    return ctx->init_handler(data, prev);
}


/*
 * q->conf_file (_Unchecked: ngx_path_t keeps it for messages only); nginx
 * names it only for a path from a directive, which sets it
 */
static const char *__null_terminated
ngx_file_path_conf_file(ngx_path_t *q)
{
    const char  *__null_terminated s;

    s = "";

    __unsafe {
        if (q->conf_file) {
            s = ngx_safe_cstr(q->conf_file);
        }
    }

    return s;
}

#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif


/*
 * The messages. op is one of nginx's *_n names ("open()"); names are NUL
 * terminated, as nginx builds them (ngx_safe_cstr).
 */
static void
ngx_file_log_failed(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *__null_terminated op, u_char *name)
{
    NGX_SAFE_LOG(level, log, err, "%s \"%s\" failed",
                 NGX_SAFE_CSTR(op), NGX_SAFE_CSTR(ngx_safe_cstr(name)));
}


static void
ngx_file_log_failed2(ngx_uint_t level, ngx_log_t *log, ngx_err_t err,
    const char *__null_terminated op, u_char *from, u_char *to)
{
    NGX_SAFE_LOG(level, log, err, "%s \"%s\" to \"%s\" failed",
                 NGX_SAFE_CSTR(op), NGX_SAFE_CSTR(ngx_safe_cstr(from)),
                 NGX_SAFE_CSTR(ngx_safe_cstr(to)));
}


static void
ngx_file_log_warn(ngx_temp_file_t *tf)
{
    NGX_SAFE_LOG(tf->log_level, tf->file.log, 0, "%s %V",
                 NGX_SAFE_STATIC_CSTR(tf->warn), NGX_SAFE_STR(&tf->file.name));
}


static void
ngx_file_log_chown(ngx_log_t *log, u_char *name, ngx_uid_t user)
{
    NGX_SAFE_LOG(NGX_LOG_EMERG, log, ngx_errno, "chown(\"%s\", %d) failed",
                 NGX_SAFE_CSTR(ngx_safe_cstr(name)), NGX_SAFE_CINT(user));
}


/* a read or write moved fewer than all of the bytes asked for */
static void
ngx_file_log_short(ngx_log_t *log, ngx_uint_t write, ssize_t n, off_t size,
    u_char *name)
{
    if (write) {
        NGX_SAFE_LOG(NGX_LOG_ALERT, log, 0,
                     ngx_write_fd_n " has written only %z of %O to %s",
                     NGX_SAFE_SSIZE(n), NGX_SAFE_OFF(size),
                     NGX_SAFE_CSTR(ngx_safe_cstr(name)));

    } else {
        NGX_SAFE_LOG(NGX_LOG_ALERT, log, 0,
                     ngx_read_fd_n " has read only %z of %O from %s",
                     NGX_SAFE_SSIZE(n), NGX_SAFE_OFF(size),
                     NGX_SAFE_CSTR(ngx_safe_cstr(name)));
    }
}


static void
ngx_file_log_invalid(ngx_conf_t *cf, ngx_str_t *value)
{
    NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0, "invalid value \"%V\"",
                      NGX_SAFE_STR(value));
}


typedef enum {
    NGX_FILE_MSG_PATH_USED = 0,
    NGX_FILE_MSG_PATH_DEFAULT_TWICE,
    NGX_FILE_MSG_PATH_DEFAULT,
    NGX_FILE_MSG_PATH_LEVELS
} ngx_file_path_msg_e;


/* q is the cycle's path whose name a new path repeats */
static void
ngx_file_log_path(ngx_conf_t *cf, ngx_file_path_msg_e msg, ngx_path_t *q)
{
    switch (msg) {

    case NGX_FILE_MSG_PATH_USED:
        NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                          "the same path name \"%V\" "
                          "used in %s:%ui and",
                          NGX_SAFE_STR(&q->name),
                          NGX_SAFE_CSTR(ngx_file_path_conf_file(q)),
                          NGX_SAFE_UINT(q->line));
        break;

    case NGX_FILE_MSG_PATH_DEFAULT_TWICE:
        NGX_SAFE_LOG(NGX_LOG_EMERG, cf->log, 0,
                     "the default path name \"%V\" has "
                     "the same name as another default path, "
                     "but the different levels, you need to "
                     "redefine one of them in http section",
                     NGX_SAFE_STR(&q->name));
        break;

    case NGX_FILE_MSG_PATH_DEFAULT:
        NGX_SAFE_LOG(NGX_LOG_EMERG, cf->log, 0,
                     "the path name \"%V\" in %s:%ui has "
                     "the same name as default path, but "
                     "the different levels, you need to "
                     "define default path in http section",
                     NGX_SAFE_STR(&q->name),
                     NGX_SAFE_CSTR(ngx_file_path_conf_file(q)),
                     NGX_SAFE_UINT(q->line));
        break;

    case NGX_FILE_MSG_PATH_LEVELS:
        NGX_SAFE_CONF_LOG(NGX_LOG_EMERG, cf, 0,
                          "the same path name \"%V\" in %s:%ui "
                          "has the different levels than",
                          NGX_SAFE_STR(&q->name),
                          NGX_SAFE_CSTR(ngx_file_path_conf_file(q)),
                          NGX_SAFE_UINT(q->line));
        break;
    }
}


/* the number into the 11 bytes at p: 10 digits and a NUL */
static void
ngx_file_put_number(u_char *__counted_by(11) p, uint32_t n)
{
    size_t  len;

    NGX_SAFE_SNPRINTF(&len, p, 11, "%010uD%Z", NGX_SAFE_UINT32(n));
}


/* to's name, a dot, the number and a NUL into the size bytes at name */
static void
ngx_file_put_temp_name(u_char *__counted_by(size) name, size_t size,
    ngx_str_t *to, uint32_t n)
{
    size_t  len;

    NGX_SAFE_SNPRINTF(&len, name, size, "%*s.%010uD%Z",
                      NGX_SAFE_BYTES(to->data, to->len), NGX_SAFE_UINT32(n));
}

ngx_int_t
ngx_get_full_name(ngx_pool_t *pool, ngx_str_t *prefix, ngx_str_t *name)
{
    size_t      len;
    u_char     *p, *n;
    ngx_int_t   rc;

    rc = ngx_test_full_name(name);

    if (rc == NGX_OK) {
        return rc;
    }

    len = prefix->len;

#if (NGX_WIN32)

    if (rc == 2) {
        len = rc;
    }

#endif

    /*
     * zeroed, like every pool block in Safe C: a copy that leaves bytes
     * unwritten (CVE-2026-141133, ngx_cpystrn stopping at a NUL) then sends
     * zeros, not old heap bytes
     */
    n = ngx_pcalloc(pool, len + name->len + 1);
    if (n == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(n, prefix->data, len);
    p = n + len;

    /*
     * len bytes and then a NUL: the name is counted, so a copy that stops at
     * a NUL inside it (ngx_cpystrn did) would leave the rest of the new name
     * uninitialized while its len still counts those bytes
     */
    ngx_memcpy(p, name->data, name->len);
    p[name->len] = '\0';

    ngx_safe_str_set(name, n, len + name->len);

    return NGX_OK;
}


static ngx_int_t
ngx_test_full_name(ngx_str_t *name)
{
#if (NGX_WIN32)
    u_char  c0, c1;

    c0 = name->data[0];

    if (name->len < 2) {
        if (c0 == '/') {
            return 2;
        }

        return NGX_DECLINED;
    }

    c1 = name->data[1];

    if (c1 == ':') {
        c0 |= 0x20;

        if ((c0 >= 'a' && c0 <= 'z')) {
            return NGX_OK;
        }

        return NGX_DECLINED;
    }

    if (c1 == '/') {
        return NGX_OK;
    }

    if (c0 == '/') {
        return 2;
    }

    return NGX_DECLINED;

#else

    /* an empty name's first byte is the NUL after it, outside its count */
    if (name->len && name->data[0] == '/') {
        return NGX_OK;
    }

    return NGX_DECLINED;

#endif
}


ssize_t
ngx_write_chain_to_temp_file(ngx_temp_file_t *tf, ngx_chain_t *chain)
{
    ngx_int_t  rc;

    if (tf->file.fd == NGX_INVALID_FILE) {
        rc = ngx_create_temp_file(&tf->file, tf->path, tf->pool,
                                  tf->persistent, tf->clean, tf->access);

        if (rc != NGX_OK) {
            return rc;
        }

        if (tf->log_level) {
            ngx_file_log_warn(tf);
        }
    }

#if (NGX_THREADS && NGX_HAVE_PWRITEV)

    if (tf->thread_write) {
        return ngx_thread_write_chain_to_file(&tf->file, chain, tf->offset,
                                              tf->pool);
    }

#endif

    return ngx_write_chain_to_file(&tf->file, chain, tf->offset, tf->pool);
}


ngx_int_t
ngx_create_temp_file(ngx_file_t *file, ngx_path_t *path, ngx_pool_t *pool,
    ngx_uint_t persistent, ngx_uint_t clean, ngx_uint_t access)
{
    size_t                    levels, len;
    u_char                   *p, *data;
    uint32_t                  n;
    ngx_err_t                 err;
    ngx_str_t                 name;
    ngx_uint_t                prefix;
    ngx_pool_cleanup_t       *cln;

    if (file->name.len) {
        name = file->name;
        levels = 0;
        prefix = 1;

    } else {
        name = path->name;
        levels = path->len;
        prefix = 0;
    }

    len = name.len + 1 + levels + 10;

    /*
     * data is the name and its NUL; file->name counts only the name, so the
     * number and its NUL are written through data
     */
    data = ngx_pnalloc(pool, len + 1);
    if (data == NULL) {
        return NGX_ERROR;
    }

    ngx_safe_str_set(&file->name, data, len);

#if 0
    for (i = 0; i < file->name.len; i++) {
        file->name.data[i] = 'X';
    }
#endif

    ngx_memcpy(data, name.data, name.len);
    p = data + name.len;

    if (prefix) {
        *p = '.';
    }

    p += 1 + levels;

    n = (uint32_t) ngx_next_temp_number(0);

    cln = ngx_pool_cleanup_add(pool, sizeof(ngx_pool_cleanup_file_t));
    if (cln == NULL) {
        return NGX_ERROR;
    }

    for ( ;; ) {
        ngx_file_put_number(p, n);

        if (!prefix) {
            ngx_create_hashed_filename(path, file->name.data, file->name.len);
        }

        ngx_log_debug1(NGX_LOG_DEBUG_CORE, file->log, 0,
                       "hashed path: %s", file->name.data);

        file->fd = ngx_open_tempfile(file->name.data, persistent, access);

        ngx_log_debug1(NGX_LOG_DEBUG_CORE, file->log, 0,
                       "temp fd:%d", file->fd);

        if (file->fd != NGX_INVALID_FILE) {

            ngx_safe_cleanup_file(cln, clean, file->fd, file->name.data,
                                 ngx_safe_pool_log(pool));

            return NGX_OK;
        }

        err = ngx_errno;

        if (err == NGX_EEXIST_FILE) {
            n = (uint32_t) ngx_next_temp_number(1);
            continue;
        }

        if ((path->level[0] == 0) || (err != NGX_ENOPATH)) {
            ngx_file_log_failed(NGX_LOG_CRIT, file->log, err,
                                ngx_open_tempfile_n, file->name.data);
            return NGX_ERROR;
        }

        if (ngx_create_path(file, path) == NGX_ERROR) {
            return NGX_ERROR;
        }
    }
}


void
ngx_create_hashed_filename(ngx_path_t *path, u_char *__counted_by(len) file,
    size_t len)
{
    size_t      i, level, end;
    ngx_uint_t  n;

    i = path->name.len + 1;
    end = len;

    file[path->name.len + path->len]  = '/';

    for (n = 0; n < NGX_MAX_PATH_LEVEL; n++) {
        level = path->level[n];

        if (level == 0) {
            break;
        }

        end -= level;
        file[i - 1] = '/';
        ngx_memcpy(&file[i], &file[end], level);
        i += level + 1;
    }
}


ngx_int_t
ngx_create_path(ngx_file_t *file, ngx_path_t *path)
{
    size_t      pos;
    ngx_err_t   err;
    ngx_uint_t  i;

    pos = path->name.len;

    for (i = 0; i < NGX_MAX_PATH_LEVEL; i++) {
        if (path->level[i] == 0) {
            break;
        }

        pos += path->level[i] + 1;

        file->name.data[pos] = '\0';

        ngx_log_debug1(NGX_LOG_DEBUG_CORE, file->log, 0,
                       "temp file: \"%s\"", file->name.data);

        if (ngx_create_dir(ngx_safe_cstr(file->name.data), 0700)
            == NGX_FILE_ERROR)
        {
            err = ngx_errno;
            if (err != NGX_EEXIST) {
                ngx_file_log_failed(NGX_LOG_CRIT, file->log, err,
                                ngx_create_dir_n, file->name.data);
                return NGX_ERROR;
            }
        }

        file->name.data[pos] = '/';
    }

    return NGX_OK;
}


ngx_err_t
ngx_create_full_path(u_char *dir, ngx_uint_t access)
{
    u_char     *p, *d, ch;
    ngx_err_t   err;

    err = 0;
    d = ngx_safe_cstr_bytes(dir);

#if (NGX_WIN32)
    p = d + 3;
#else
    p = d + 1;
#endif

    for ( /* void */ ; *p; p++) {
        ch = *p;

        if (ch != '/') {
            continue;
        }

        *p = '\0';

        if (ngx_create_dir(ngx_safe_cstr(dir), access) == NGX_FILE_ERROR) {
            err = ngx_errno;

            switch (err) {
            case NGX_EEXIST:
                err = 0;
            case NGX_EACCES:
                break;

            default:
                return err;
            }
        }

        *p = '/';
    }

    return err;
}


ngx_atomic_uint_t
ngx_next_temp_number(ngx_uint_t collision)
{
    ngx_atomic_uint_t  n, add;

    n = ngx_temp_number_add(collision, &add);

    return n + add;
}


char *_Nullable
ngx_conf_set_path_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ssize_t      level;
    ngx_str_t   *value;
    ngx_int_t    k;
    ngx_uint_t   i, n;
    ngx_path_t  *path;

    if (ngx_file_conf_path_get(conf, cmd)) {
        return ngx_safe_conf_msg("is duplicate");
    }

    path = ngx_file_path_alloc(cf);
    if (path == NULL) {
        return ngx_safe_conf_error();
    }

    value = ngx_safe_conf_args(cf);

    path->name = value[1];

    /* an empty name has no last byte */
    if (path->name.len && path->name.data[path->name.len - 1] == '/') {
        ngx_safe_str_set(&path->name, path->name.data, path->name.len - 1);
    }

    if (ngx_conf_full_name(cf->cycle, &path->name, 0) != NGX_OK) {
        return ngx_safe_conf_error();
    }

    path->conf_file = cf->conf_file->file.name.data;
    path->line = cf->conf_file->line;

    for (i = 0, n = 2; n < cf->args->nelts; i++, n++) {
        level = ngx_atoi(value[n].data, value[n].len);
        if (level == NGX_ERROR || level == 0) {
            return ngx_safe_conf_msg("invalid value");
        }

        path->level[i] = level;
        path->len += level + 1;
    }

    if (path->len > 10 + i) {
        return ngx_safe_conf_msg("invalid value");
    }

    ngx_file_conf_path_set(conf, cmd, path);

    k = ngx_file_add_path(cf, path);
    if (k == NGX_ERROR) {
        return ngx_safe_conf_error();
    }

    ngx_file_conf_path_set(conf, cmd, ngx_file_paths_get(&cf->cycle->paths, k));

    return NGX_CONF_OK;
}


/*
 * __unsafe for the ngx_path_t ** of nginx's API, which the ownership rules
 * do not follow; the work is in ngx_file_init_path
 */
#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif
__unsafe char *
ngx_conf_merge_path_value(ngx_conf_t *cf, ngx_path_t *_Unchecked *path,
    ngx_path_t *prev, ngx_path_init_t *init)
{
    ngx_int_t    k;
    ngx_uint_t   i;
    ngx_path_t  *p;

    if (*path) {
        return NGX_CONF_OK;
    }

    if (prev) {
        *path = prev;
        return NGX_CONF_OK;
    }

    p = ngx_pcalloc(cf->pool, sizeof(ngx_path_t));
    if (p == NULL) {
        return ngx_safe_conf_error();
    }

    *path = p;

    p->name = init->name;

    for (i = 0; i < NGX_MAX_PATH_LEVEL; i++) {
        p->level[i] = init->level[i];
    }

    k = ngx_file_init_path(cf, p);
    if (k == NGX_ERROR) {
        return ngx_safe_conf_error();
    }

    *path = ngx_file_paths_get(&cf->cycle->paths, k);

    return NGX_CONF_OK;
}


ngx_int_t
ngx_add_path(ngx_conf_t *cf, ngx_path_t *_Unchecked *slot)
{
    ngx_int_t  k;

    /* __unsafe for the ngx_path_t ** of nginx's API, as above */
    __unsafe {
        k = ngx_file_add_path(cf, *slot);
    }

    if (k == NGX_ERROR) {
        return NGX_ERROR;
    }

    __unsafe {
        *slot = ngx_file_paths_get(&cf->cycle->paths, k);
    }

    return NGX_OK;
}
#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif


/* the full name and len of a default path, then ngx_file_add_path */
static ngx_int_t
ngx_file_init_path(ngx_conf_t *cf, ngx_path_t *path)
{
    ngx_uint_t  i;

    if (ngx_conf_full_name(cf->cycle, &path->name, 0) != NGX_OK) {
        return NGX_ERROR;
    }

    for (i = 0; i < NGX_MAX_PATH_LEVEL; i++) {
        path->len += path->level[i] + (path->level[i] ? 1 : 0);
    }

    return ngx_file_add_path(cf, path);
}


/* the word starts with prefix */
static ngx_uint_t
ngx_file_has_prefix(ngx_str_t *word, const char *__counted_by(n) prefix,
    size_t n)
{
    return word->len >= n && ngx_memcmp(word->data, prefix, n) == 0;
}


/* the word is s from byte off to its end */
static ngx_uint_t
ngx_file_rest_is(ngx_str_t *word, size_t off, const char *__counted_by(n) s,
    size_t n)
{
    return word->len - off == n && ngx_memcmp(word->data + off, s, n) == 0;
}


char *_Nullable
ngx_conf_set_access_slot(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    size_t       off;
    ngx_str_t   *value;
    ngx_uint_t   i, right, shift, *access, user;

    access = ngx_safe_conf_uint(conf, cmd);

    if (*access != NGX_CONF_UNSET_UINT) {
        return ngx_safe_conf_msg("is duplicate");
    }

    value = ngx_safe_conf_args(cf);

    *access = 0;
    user = 0600;

    /*
     * the words are counted, so they are compared by length and memcmp where
     * nginx used strncmp and strcmp on their NUL terminated bytes
     */
    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_file_has_prefix(&value[i], "user:", sizeof("user:") - 1)) {
            shift = 6;
            off = sizeof("user:") - 1;
            user = 0;

        } else if (ngx_file_has_prefix(&value[i], "group:",
                                       sizeof("group:") - 1))
        {
            shift = 3;
            off = sizeof("group:") - 1;

        } else if (ngx_file_has_prefix(&value[i], "all:", sizeof("all:") - 1))
        {
            shift = 0;
            off = sizeof("all:") - 1;

        } else {
            goto invalid;
        }

        if (ngx_file_rest_is(&value[i], off, "rw", 2)) {
            right = 6;

        } else if (ngx_file_rest_is(&value[i], off, "r", 1)) {
            right = 4;

        } else {
            goto invalid;
        }

        *access |= right << shift;
    }

    *access |= user;

    return NGX_CONF_OK;

invalid:

    ngx_file_log_invalid(cf, &value[i]);

    return ngx_safe_conf_error();
}


/*
 * the index in the cycle's paths of the path of the same name as path, or
 * of path itself added there; an index, not a pointer, as the result may
 * be either
 */
static ngx_int_t
ngx_file_add_path(ngx_conf_t *cf, ngx_path_t *path)
{
    ngx_uint_t   i, n;
    ngx_path_t  *q;

    for (i = 0; i < cf->cycle->paths.nelts; i++) {
        q = ngx_file_paths_get(&cf->cycle->paths, i);

        if (q->name.len == path->name.len
            && ngx_memcmp(q->name.data, path->name.data, path->name.len)
               == 0)
        {
            if (q->data != path->data) {
                ngx_file_log_path(cf, NGX_FILE_MSG_PATH_USED, q);
                return NGX_ERROR;
            }

            for (n = 0; n < NGX_MAX_PATH_LEVEL; n++) {
                if (q->level[n] != path->level[n]) {
                    if (path->conf_file == NULL) {
                        if (q->conf_file == NULL) {
                            ngx_file_log_path(cf,
                                              NGX_FILE_MSG_PATH_DEFAULT_TWICE,
                                              q);
                            return NGX_ERROR;
                        }

                        ngx_file_log_path(cf, NGX_FILE_MSG_PATH_DEFAULT, q);
                        return NGX_ERROR;
                    }

                    ngx_file_log_path(cf, NGX_FILE_MSG_PATH_LEVELS, q);
                    return NGX_ERROR;
                }

                if (q->level[n] == 0) {
                    break;
                }
            }

            return i;
        }
    }

    if (ngx_file_paths_append(&cf->cycle->paths, path) != NGX_OK) {
        return NGX_ERROR;
    }

    return cf->cycle->paths.nelts - 1;
}


ngx_int_t
ngx_create_paths(ngx_cycle_t *cycle, ngx_uid_t user)
{
    ngx_err_t         err;
    ngx_uint_t        i;
    ngx_log_t        *log;
    ngx_path_t       *path;

    log = ngx_safe_cycle_log(cycle);

    for (i = 0; i < cycle->paths.nelts; i++) {
        path = ngx_file_paths_get(&cycle->paths, i);

        if (ngx_create_dir(ngx_safe_cstr(path->name.data), 0700)
            == NGX_FILE_ERROR)
        {
            err = ngx_errno;
            if (err != NGX_EEXIST) {
                ngx_file_log_failed(NGX_LOG_EMERG, log, err,
                                ngx_create_dir_n, path->name.data);
                return NGX_ERROR;
            }
        }

        if (user == (ngx_uid_t) NGX_CONF_UNSET_UINT) {
            continue;
        }

#if !(NGX_WIN32)
        {
        ngx_file_info_t   fi;

        if (ngx_file_stat(ngx_safe_cstr(path->name.data), &fi)
            == NGX_FILE_ERROR)
        {
            ngx_file_log_failed(NGX_LOG_EMERG, log, ngx_errno,
                                ngx_file_info_n, path->name.data);
            return NGX_ERROR;
        }

        if (fi.st_uid != user) {
            if (ngx_file_chown(ngx_safe_cstr(path->name.data), user) == -1) {
                ngx_file_log_chown(log, path->name.data, user);
                return NGX_ERROR;
            }
        }

        if ((fi.st_mode & (S_IRUSR|S_IWUSR|S_IXUSR))
                                                  != (S_IRUSR|S_IWUSR|S_IXUSR))
        {
            fi.st_mode |= (S_IRUSR|S_IWUSR|S_IXUSR);

            if (ngx_file_chmod(ngx_safe_cstr(path->name.data), fi.st_mode)
                == -1)
            {
                ngx_file_log_failed(NGX_LOG_EMERG, log, ngx_errno,
                                "chmod()", path->name.data);
                return NGX_ERROR;
            }
        }
        }
#endif
    }

    return NGX_OK;
}


ngx_int_t
ngx_ext_rename_file(ngx_str_t *src, ngx_str_t *to, ngx_ext_rename_file_t *ext)
{
    u_char           *_Owned _Nullable name;
    ngx_err_t         err;
    ngx_copy_file_t   cf;

#if !(NGX_WIN32)

    if (ext->access) {
        if (ngx_file_chmod(ngx_safe_cstr(src->data), ext->access)
            == NGX_FILE_ERROR)
        {
            ngx_file_log_failed(NGX_LOG_CRIT, ext->log, ngx_errno,
                                ngx_change_file_access_n, src->data);
            err = 0;
            goto failed;
        }
    }

#endif

    if (ext->time != -1) {
        if (ngx_set_file_time(src->data, ext->fd, ext->time) != NGX_OK) {
            ngx_file_log_failed(NGX_LOG_CRIT, ext->log, ngx_errno,
                                ngx_set_file_time_n, src->data);
            err = 0;
            goto failed;
        }
    }

    if (ngx_rename_file(ngx_safe_cstr(src->data), ngx_safe_cstr(to->data))
        != NGX_FILE_ERROR)
    {
        return NGX_OK;
    }

    err = ngx_errno;

    if (err == NGX_ENOPATH) {

        if (!ext->create_path) {
            goto failed;
        }

        err = ngx_create_full_path(to->data, ngx_dir_access(ext->path_access));

        if (err) {
            ngx_file_log_failed(NGX_LOG_CRIT, ext->log, err,
                                ngx_create_dir_n, to->data);
            err = 0;
            goto failed;
        }

        if (ngx_rename_file(ngx_safe_cstr(src->data), ngx_safe_cstr(to->data))
            != NGX_FILE_ERROR)
        {
            return NGX_OK;
        }

        err = ngx_errno;
    }

#if (NGX_WIN32)

    if (err == NGX_EEXIST || err == NGX_EEXIST_FILE) {
        err = ngx_win32_rename_file(src, to, ext->log);

        if (err == 0) {
            return NGX_OK;
        }
    }

#endif

    if (err == NGX_EXDEV) {

        cf.size = -1;
        cf.buf_size = 0;
        cf.access = ext->access;
        cf.time = ext->time;
        ngx_file_copy_set_log(&cf, ext->log);

        name = ngx_alloc(to->len + 1 + 10 + 1, ext->log);
        if (name == NULL) {
            return NGX_ERROR;
        }

        ngx_file_put_temp_name(name, to->len + 1 + 10 + 1, to,
                               (uint32_t) ngx_next_temp_number(0));

        if (ngx_copy_file(src->data, name, &cf) == NGX_OK) {

            if (ngx_rename_file(ngx_safe_cstr(name), ngx_safe_cstr(to->data))
                != NGX_FILE_ERROR)
            {
                ngx_free(name);

                if (ngx_delete_file(ngx_safe_cstr(src->data))
                    == NGX_FILE_ERROR)
                {
                    ngx_file_log_failed(NGX_LOG_CRIT, ext->log, ngx_errno,
                                ngx_delete_file_n, src->data);
                    return NGX_ERROR;
                }

                return NGX_OK;
            }

            ngx_file_log_failed2(NGX_LOG_CRIT, ext->log, ngx_errno,
                                 ngx_rename_file_n, name, to->data);

            if (ngx_delete_file(ngx_safe_cstr(name)) == NGX_FILE_ERROR) {
                ngx_file_log_failed(NGX_LOG_CRIT, ext->log, ngx_errno,
                                ngx_delete_file_n, name);

            }
        }

        ngx_free(name);

        err = 0;
    }

failed:

    if (ext->delete_file) {
        if (ngx_delete_file(ngx_safe_cstr(src->data)) == NGX_FILE_ERROR) {
            ngx_file_log_failed(NGX_LOG_CRIT, ext->log, ngx_errno,
                                ngx_delete_file_n, src->data);
        }
    }

    if (err) {
        ngx_file_log_failed2(NGX_LOG_CRIT, ext->log, err,
                                 ngx_rename_file_n, src->data, to->data);
    }

    return NGX_ERROR;
}


ngx_int_t
ngx_copy_file(u_char *from, u_char *to, ngx_copy_file_t *cf)
{
    char             *_Owned _Nullable buf;
    off_t             size;
    time_t            time;
    size_t            len;
    ssize_t           n;
    ngx_fd_t          fd, nfd;
    ngx_int_t         rc;
    ngx_uint_t        access;
    ngx_file_info_t   fi;

    rc = NGX_ERROR;
    buf = NULL;
    nfd = NGX_INVALID_FILE;

    fd = ngx_open_file(ngx_safe_cstr(from), NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);

    if (fd == NGX_INVALID_FILE) {
        ngx_file_log_failed(NGX_LOG_CRIT, cf->log, ngx_errno,
                                ngx_open_file_n, from);
        goto failed;
    }

    if (cf->size != -1 && cf->access != 0 && cf->time != -1) {
        size = cf->size;
        access = cf->access;
        time = cf->time;

    } else {
        if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
            ngx_file_log_failed(NGX_LOG_ALERT, cf->log, ngx_errno,
                                ngx_fd_info_n, from);

            goto failed;
        }

        size = (cf->size != -1) ? cf->size : ngx_file_size(&fi);
        access = cf->access ? cf->access : ngx_file_access(&fi);
        time = (cf->time != -1) ? cf->time : ngx_file_mtime(&fi);
    }

    len = cf->buf_size ? cf->buf_size : 65536;

    if ((off_t) len > size) {
        len = (size_t) size;
    }

    buf = ngx_alloc(len, cf->log);
    if (buf == NULL) {
        goto failed;
    }

    nfd = ngx_open_file(ngx_safe_cstr(to), NGX_FILE_WRONLY, NGX_FILE_TRUNCATE,
                        access);

    if (nfd == NGX_INVALID_FILE) {
        ngx_file_log_failed(NGX_LOG_CRIT, cf->log, ngx_errno,
                                ngx_open_file_n, to);
        goto failed;
    }

    while (size > 0) {

        if ((off_t) len > size) {
            len = (size_t) size;
        }

        n = ngx_read_fd(fd, buf, len);

        if (n == -1) {
            ngx_file_log_failed(NGX_LOG_ALERT, cf->log, ngx_errno,
                                ngx_read_fd_n, from);
            goto failed;
        }

        if ((size_t) n != len) {
            ngx_file_log_short(cf->log, 0, n, size, from);
            goto failed;
        }

        n = ngx_file_write_fd(nfd, buf, len);

        if (n == -1) {
            ngx_file_log_failed(NGX_LOG_ALERT, cf->log, ngx_errno,
                                ngx_write_fd_n, to);
            goto failed;
        }

        if ((size_t) n != len) {
            ngx_file_log_short(cf->log, 1, n, size, to);
            goto failed;
        }

        size -= n;
    }

    if (ngx_set_file_time(to, nfd, time) != NGX_OK) {
        ngx_file_log_failed(NGX_LOG_ALERT, cf->log, ngx_errno,
                                ngx_set_file_time_n, to);
        goto failed;
    }

    rc = NGX_OK;

failed:

    if (nfd != NGX_INVALID_FILE) {
        if (ngx_close_file(nfd) == NGX_FILE_ERROR) {
            ngx_file_log_failed(NGX_LOG_ALERT, cf->log, ngx_errno,
                                ngx_close_file_n, to);
        }
    }

    if (fd != NGX_INVALID_FILE) {
        if (ngx_close_file(fd) == NGX_FILE_ERROR) {
            ngx_file_log_failed(NGX_LOG_ALERT, cf->log, ngx_errno,
                                ngx_close_file_n, from);
        }
    }

    if (buf) {
        ngx_free(buf);
    }

    return rc;
}


/*
 * ctx->init_handler() - see ctx->alloc
 * ctx->file_handler() - file handler
 * ctx->pre_tree_handler() - handler is called before entering directory
 * ctx->post_tree_handler() - handler is called after leaving directory
 * ctx->spec_handler() - special (socket, FIFO, etc.) file handler
 *
 * ctx->data - some data structure, it may be the same on all levels, or
 *     reallocated if ctx->alloc is nonzero
 *
 * ctx->alloc - a size of data structure that is allocated at every level
 *     and is initialized by ctx->init_handler()
 *
 * ctx->log - a log
 *
 * on fatal (memory) error handler must return NGX_ABORT to stop walking tree
 */

ngx_int_t
ngx_walk_tree(ngx_tree_ctx_t *ctx, ngx_str_t *tree)
{
    void       *_Owned _Nullable data;
    void       *__single _Unchecked _Nullable prev;
    u_char     *p, *name;
    u_char     *_Owned _Nullable buf;
    size_t      len, size;
    ngx_int_t   rc;
    ngx_err_t   err;
    ngx_str_t   file;
    ngx_dir_t   dir;

    /* buf is size + 1 bytes: the longest path so far and its NUL */
    buf = NULL;
    size = 0;

    ngx_log_debug1(NGX_LOG_DEBUG_CORE, ctx->log, 0,
                   "walk tree \"%V\"", tree);

    if (ngx_open_dir(tree, &dir) == NGX_ERROR) {
        ngx_file_log_failed(NGX_LOG_CRIT, ctx->log, ngx_errno,
                                ngx_open_dir_n, tree->data);
        return NGX_ERROR;
    }

    prev = ctx->data;

    if (ctx->alloc) {
        data = ngx_alloc(ctx->alloc, ctx->log);
        if (data == NULL) {
            goto failed;
        }

        if (ngx_walk_tree_init(ctx, data, prev) == NGX_ABORT) {
            goto failed;
        }

        ctx->data = data;

    } else {
        data = NULL;
    }

    for ( ;; ) {

        ngx_set_errno(0);

        if (ngx_read_dir(&dir) == NGX_ERROR) {
            err = ngx_errno;

            if (err == NGX_ENOMOREFILES) {
                rc = NGX_OK;

            } else {
                ngx_file_log_failed(NGX_LOG_CRIT, ctx->log, err,
                                ngx_read_dir_n, tree->data);
                rc = NGX_ERROR;
            }

            goto done;
        }

        len = ngx_file_de_namelen(&dir);
        name = ngx_file_de_name(&dir);

        ngx_log_debug2(NGX_LOG_DEBUG_CORE, ctx->log, 0,
                      "tree name %uz:\"%s\"", len, name);

        if (len == 1 && name[0] == '.') {
            continue;
        }

        if (len == 2 && name[0] == '.' && name[1] == '.') {
            continue;
        }

        if (buf == NULL || tree->len + 1 + len > size) {

            if (buf) {
                ngx_free(buf);
            }

            size = tree->len + 1 + len;

            buf = ngx_alloc(size + 1, ctx->log);
            if (buf == NULL) {
                goto failed;
            }
        }

        ngx_memcpy(buf, tree->data, tree->len);
        p = buf + tree->len;
        *p++ = '/';
        ngx_memcpy(p, name, len + 1);

        ngx_safe_str_set(&file, buf, tree->len + 1 + len);

        ngx_log_debug1(NGX_LOG_DEBUG_CORE, ctx->log, 0,
                       "tree path \"%s\"", file.data);

        if (!dir.valid_info) {
            if (ngx_file_de_info(file.data, &dir) == NGX_FILE_ERROR) {
                ngx_file_log_failed(NGX_LOG_CRIT, ctx->log, ngx_errno,
                                ngx_de_info_n, file.data);
                continue;
            }
        }

        if (ngx_de_is_file(&dir)) {

            ngx_log_debug1(NGX_LOG_DEBUG_CORE, ctx->log, 0,
                           "tree file \"%s\"", file.data);

            ctx->size = ngx_de_size(&dir);
            ctx->fs_size = ngx_de_fs_size(&dir);
            ctx->access = ngx_de_access(&dir);
            ctx->mtime = ngx_de_mtime(&dir);

            if (ngx_walk_tree_call(ctx, NGX_FILE_TREE_FILE, &file)
                == NGX_ABORT)
            {
                goto failed;
            }

        } else if (ngx_de_is_dir(&dir)) {

            ngx_log_debug1(NGX_LOG_DEBUG_CORE, ctx->log, 0,
                           "tree enter dir \"%s\"", file.data);

            ctx->access = ngx_de_access(&dir);
            ctx->mtime = ngx_de_mtime(&dir);

            rc = ngx_walk_tree_call(ctx, NGX_FILE_TREE_PRE, &file);

            if (rc == NGX_ABORT) {
                goto failed;
            }

            if (rc == NGX_DECLINED) {
                ngx_log_debug1(NGX_LOG_DEBUG_CORE, ctx->log, 0,
                               "tree skip dir \"%s\"", file.data);
                continue;
            }

            if (ngx_walk_tree(ctx, &file) == NGX_ABORT) {
                goto failed;
            }

            ctx->access = ngx_de_access(&dir);
            ctx->mtime = ngx_de_mtime(&dir);

            if (ngx_walk_tree_call(ctx, NGX_FILE_TREE_POST, &file)
                == NGX_ABORT)
            {
                goto failed;
            }

        } else {

            ngx_log_debug1(NGX_LOG_DEBUG_CORE, ctx->log, 0,
                           "tree special \"%s\"", file.data);

            if (ngx_walk_tree_call(ctx, NGX_FILE_TREE_SPEC, &file)
                == NGX_ABORT)
            {
                goto failed;
            }
        }
    }

failed:

    rc = NGX_ABORT;

done:

    if (buf) {
        ngx_free(buf);
    }

    if (data) {
        ctx->data = prev;
        ngx_free(data);
    }

    if (ngx_file_close_dir(&dir) == NGX_ERROR) {
        ngx_file_log_failed(NGX_LOG_CRIT, ctx->log, ngx_errno,
                                ngx_close_dir_n, tree->data);
    }

    return rc;
}
