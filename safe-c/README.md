# nginx in Safe C: mp4 module, ngx_file.c and the mail auth_http module

This branch ports `src/http/modules/ngx_http_mp4_module.c`, `src/core/ngx_file.c` and
`src/mail/ngx_mail_auth_http_module.c` to [Safe C](https://github.com/safe-c-project/safe-c). With ownership
checking on (the default), all three compile with no errors: no use after free, no pointer outliving its pool, no out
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

The build passes `src/core` with `-iquote`, so these headers are checked as the program's own code: a function in an
`-isystem` header has no ownership contract and could not be called.

`__unsafe` functions per file: ngx_file.c 36 to 13, the mp4 module 18 to 4, auth_http 42 to 26. What is left: libc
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

## Run it

```sh
safe-c/build.sh safe      # nginx with ngx_file.c, the mp4 and the auth_http modules built by safecc
safe-c/build.sh plain     # stock clang, for comparison
safe-c/check.sh           # the Safe C check of the three files, ownership on
safe-c/test/compare.sh    # serve every test MP4 at several ranges from both builds and compare the bytes
safe-c/test/mail.sh       # POP3 and SMTP logins through auth_http on both builds (or: mail.sh asan), compared byte for byte
safe-c/test/safe-log.sh   # the typed log formatter against ngx_snprintf, byte for byte
```

`SAFE_C_FLAGS="-mllvm -safe-c-ownership=false"` turns ownership checking off for either script. That is a reduced
mode: it lets through an integer passed where nginx's variadic `%V` reads a pointer, and `void *` callback casts.
