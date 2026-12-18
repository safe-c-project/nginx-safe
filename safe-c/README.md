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
- What the checker can't follow is in small `__unsafe` helpers, each with a comment saying why: nginx's variadic
  logging, opening a file whose name and log live outside the request pool, `ngx_directio_on`, file names whose NUL
  sits past their count, untyped `ngx_array_t` elements, conf fields found by offset, and in the mail module nginx's
  connection, event and timer structs, which have no types file rules.
- `ngx_get_full_name` copies the name's bytes and then writes the NUL; `ngx_cpystrn` stopped at a NUL inside the name
  and left the rest of the new name uninitialized.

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
```

`SAFE_C_FLAGS="-mllvm -safe-c-ownership=false"` turns ownership checking off for either script. That is a reduced
mode: it lets through an integer passed where nginx's variadic `%V` reads a pointer, and `void *` callback casts.
