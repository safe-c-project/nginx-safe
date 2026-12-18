
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


/*
 * The null and true values that every http module reads (declared in
 * ngx_http_variables.h). nginx's header declares them writable, so they
 * cannot be const, and a writable global is refused in checked code; nothing
 * writes them, so they stay plain C here, in a header marked legacy.
 * Included only by ngx_http_variables.c.
 */

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif


ngx_http_variable_value_t  ngx_http_variable_null_value =
    ngx_http_variable("");
ngx_http_variable_value_t  ngx_http_variable_true_value =
    ngx_http_variable("1");
