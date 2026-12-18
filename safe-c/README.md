# nginx in Safe C: http variables, mp4 module, ngx_file.c and the mail auth_http module

This branch ports `src/http/ngx_http_variables.c`, `src/http/modules/ngx_http_mp4_module.c`, `src/core/ngx_file.c`
and `src/mail/ngx_mail_auth_http_module.c` to [Safe C](https://github.com/safe-c-project/safe-c). With ownership
checking on (the default), all four compile with no errors: no use after free, no pointer outliving its pool, no out
of bounds access outside `__unsafe` helpers. nginx's other files are unchanged, except that ngx_file.c's temp number
globals now live in `ngx_cycle.c`.

How the port works:

- Pool pointers are marked `_In_pool` / `_In_pool_of(p)` (see the
  [pool examples](https://github.com/safe-c-project/safe-c/tree/main/clang/utils/safe-c/pools)).
- `types/` restates the nginx structs and functions the files use, with bounds, nullability and pool marks:
  `ngx_core.h` for core headers, `ngx_http.h` for http ones, `ngx_mail.h` for the mail session.
- `src/core/ngx_safe_c.h` defines the annotations as nothing for a compiler without `-fsafe-c`.
- The module tables (directives, module context, the module) are plain C in `*_module_tables.h` headers marked legacy.
- What the checker can't follow is in small `__unsafe` helpers, each with a comment saying why. The ones every
  module needs (arrays, confs, logging, strings, events) are shared, in the headers below.
- `ngx_get_full_name` copies the name's bytes and then writes the NUL; `ngx_cpystrn` stopped at a NUL inside the name
  and left the rest of the new name uninitialized.

## Shared typed headers

nginx's untyped idioms are typed once, in `src/core`, instead of a helper per file:

- `ngx_safe_types.h`: `NGX_ARRAY_OF(name, T)` and `NGX_ARRAY_OF_PTR` (arrays, element size checked), `NGX_LIST_OF`,
  `NGX_QUEUE_OF(name, T, link)` (the container cast, sound because only its own insert puts links in), module confs
  (`NGX_HTTP_CONF_OF`, `NGX_MAIL_CONF_OF`, `NGX_CONF_OF` for a handler's `void *conf`), conf slots by `cmd->offset`,
  `NGX_CLEANUP_OF` (a pool cleanup with a typed handler), and accessors for strings, logs, events and timers. Each
  `__unsafe` body says why its cast is right.
- `ngx_safe_log.h` and `ngx_safe_log.c`: `NGX_SAFE_LOG(level, log, err, "fmt", NGX_SAFE_STR(&s), NGX_SAFE_UINT(n))`
  and the conf, debug and snprintf forms. Each argument carries a tag; `ngx_safe_log.c` (built with `-fsafe-c`)
  matches each conversion to its tag at run time and formats it with the type that conversion reads, so a wrong type
  is never read. A mismatch logs a fixed alert. `test/safe-log.sh` checks the output against `ngx_snprintf` byte for
  byte.
- A variable's value (`ngx_variable_value_t`) keeps its length in a 28 bit bit-field, which a bound cannot name, so
  its `data` is `_Unchecked` in `types/ngx_core.h`: `ngx_safe_var_set(v, data, len)` sets both from a pointer that has
  `len` bytes (literals: `ngx_safe_var_set_text`), and `ngx_safe_var_to_str` reads them back bounded by `len`. The
  variable's handlers are called and set through `ngx_safe_http_variable_get` and its setters, and
  `NGX_FIELD_AT_OF(name, S, T)` reads the field a table names by `offsetof`, the offset checked to lie inside `S`.
- Also there: `ngx_safe_cpymem` (nginx's `ngx_copy`, checked against the destination's bounds), the core module's
  confs, header list parts, a connection's addresses, `sockaddr_in`/`in6` by family, and the cached time, pid and
  random globals.

The build passes `src/core` with `-iquote`, so these headers are checked as the program's own code: a function in an
`-isystem` header has no ownership contract and could not be called.

`__unsafe` functions per file: ngx_file.c 36 to 13, the mp4 module 18 to 4, auth_http 42 to 26, ngx_http_variables.c
10 (from 197 errors; plus the arrays and offset fields its `NGX_*_OF` lines make). What is left: libc
calls with no contract, the atomic temp number, nginx's own handlers stored into event fields, the auth_http `ctx`
ownership protocol, and fields marked `_Unchecked`.

Checker gaps found on the way (no compiler change made):

- A function pointer field of nginx's structs can't be stored into or called through with ownership on, whether the
  struct is in nginx's headers (`-isystem`, so never the program's) or restated in a types file. A setter whose
  parameter has the field's type, called with a function of this program, works (`ngx_safe_event_set_handler`).
- A module named in a macro argument counts as outside the `__unsafe` function the macro makes; the conf macros take
  the module's prefix and paste `_module`.
- A local array of structs holding a pointer, brace initialized, is refused ("a pointer conversion between different
  types"), so a log argument keeps its pointer as an address.
- Following an `_Unchecked` field is refused outside `__unsafe`, yet an `__unsafe` function that only does that is
  refused as unneeded; an `__unsafe { }` block works.
- A zero-length buffer stored into an `_Unchecked` (single) pointer traps at run time ("Pointer above bounds while
  casting"), so a variable value's `data` is also `__unsafe_indexable`.
- A function cannot return a borrow of a parameter other than its first: `ngx_http_map_find(r, map, match)` returns
  a value of `map`, so the value is tied to `r` in a helper (the configuration outlives the request);
  `lifetimebound` on `map` does not change it.
- Copying a volatile struct of nginx's (`ngx_cached_http_log_time`) is not supported by ClangIR, even in `__unsafe`;
  the fields are read one at a time.
- An `_Unchecked` field is stored freely, so that a value's `data` and `len` go together is kept by
  `ngx_safe_var_set`, not by the checker; only the reading side is checked.
- Debug logging (`ngx_log_debugN`, only in a `--with-debug` build) is not converted, and with `-DNGX_DEBUG=1` the
  auth_http module has 8 errors.

## The auth_http module

The module's state (`ctx`) is a block of its own pool, and the pool is destroyed to free it. The port makes `ctx` an
`_Owned` pointer: the session holds it while nginx waits for an event, each handler takes it, and on every path either
puts it back or frees it. So the checker refuses a use of `ctx` after it is freed, and also a use of any header value
read from the response, since those are borrows of `ctx` (header values are offsets into the response buffer, not
pointers). This is the use after free class of CVE-2026-113425; the branch already has nginx's fix for it (the queued
reply is dropped when the auth_http request starts), and the session's own lifetime, which that CVE is about, lives in
`ngx_mail_handler.c` and is outside what this file can check.

Changes in behaviour, none visible on the wire:

- The response buffer and the peer connection struct are made when the request starts, not at the first read.
- The client's error reply is built once all headers are read, not as each `Auth-Status` arrives (the same bytes), and
  `Auth-Error-Code` is no longer copied twice.
- The request buffer may be up to 4 bytes longer than it needs to be (the longest auth method name is reserved).
- `auth_http`'s `"localhost"` and `"/"` defaults are copies in the configuration pool, not string literals.
- The auth_http response is read at `last` (nginx read at `pos`, which is always equal to `last` there).

The `NGX_MAIL_SSL` parts are not checked: this build has no mail SSL module.

mail.sh found one bug the checker could not: growing a buffer's data range by a new `last` traps when `pos` is
assigned from itself, since that `pos` keeps the old `pos..last` as its bounds. Both are now made from `start`.

## The variables

`ngx_http_variables.c` evaluates every `$variable`: a table of get and set handlers, each passed an integer `data`
that is an `offsetof` into the request, a header's name or nothing. The handler bodies are checked code; what is
left in `__unsafe` is the table's `offsetof` (`NGX_FIELD_AT_OF`), the name a prefix handler gets in `data`, the
hash's `void *` values, `r->variables` (counted by the core module's variable count), the root script and the hash
build. `ngx_http_variable_null_value` and `true_value` are plain C in `ngx_http_variables_tables.h`, as nginx's header
declares them writable. The `NGX_PCRE` parts are not checked: this build has no PCRE.

This file holds CVE-2026-89614, an out-of-bounds read in variable handling. In the port a value's bytes are set only
with a length they have, every copy into a value is checked against the buffer sized for it, and `r->variables` is
indexed against the count it was allocated with, so an access past any of them stops the worker instead of reading
on. One bug of this kind was still in the code: looking up `$http_x_foo` linked every matching header through its
`next` field, which the fastcgi, scgi and uwsgi modules also read to combine headers, so a lookup after they sized
their request could make them write past it. The checker refuses the pointer to a pointer that linking used; the port
walks the list twice, once to size the value and once to copy it, and changes no header, as nginx's own fix
(38592ee37, on its stable-1.30 branch, not on this one) does.

Changes in behaviour, none visible on the wire (`test/vars.sh` compares 18 cases byte for byte):

- `$http_*`, `$sent_http_*` and `$sent_trailer_*` no longer link the headers they find.
- `ngx_http_get_flushed_variable` checks its index (nginx read `r->variables[index]` first, unchecked).
- Numbers are formatted by `NGX_SAFE_SNPRINTF` into the buffer's size; `$connection` is formatted as `%ui` (an
  `ngx_atomic_uint_t` is an `ngx_uint_t`).
- `$realpath_root` calls `realpath(path, NULL)` and frees the result, also where nginx passed an `NGX_MAX_PATH`
  buffer.
- Prefixes are compared with `memcmp`, not `strncmp` (the same unless a name holds a NUL).
- `$request_id`'s counter and key, and the evaluation depth, are `_Thread_local` (nginx runs events on one thread).
- A key marked `NGX_HTTP_VAR_NOHASH` has its length set to 0 with its data (`ngx_hash_init` skips it either way).
- `$binary_remote_addr` aborts on an address that is neither IPv4, IPv6 nor a Unix socket (nginx read it as IPv4).

## Run it

```sh
safe-c/build.sh safe      # nginx with ngx_file.c, the variables, the mp4 and the auth_http modules built by safecc
safe-c/build.sh plain     # stock clang, for comparison
safe-c/check.sh           # the Safe C check of the four files (and ngx_safe_log.c), ownership on
safe-c/test/compare.sh    # serve every test MP4 at several ranges from both builds and compare the bytes
safe-c/test/mail.sh       # POP3 and SMTP logins through auth_http on both builds (or: mail.sh asan), compared byte for byte
safe-c/test/vars.sh       # 18 requests whose X-Vars header and access log use most variables, both builds (or: vars.sh asan)
safe-c/test/safe-log.sh   # the typed log formatter against ngx_snprintf, byte for byte
```

`SAFE_C_FLAGS="-mllvm -safe-c-ownership=false"` turns ownership checking off for either script. That is a reduced
mode: it lets through an integer passed where nginx's variadic `%V` reads a pointer, and `void *` callback casts.
