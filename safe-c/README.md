# nginx in Safe C: the http request, http variables, mp4 module, ngx_file.c and the mail auth_http module

This branch ports `src/http/ngx_http_request.c`, `src/http/ngx_http_variables.c`, `src/http/modules/ngx_http_mp4_module.c`,
`src/core/ngx_file.c` and `src/mail/ngx_mail_auth_http_module.c` to [Safe C](https://github.com/safe-c-project/safe-c). With
ownership checking on (the default), all five compile with no errors: no use after free, no pointer outliving its pool, no out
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
  and left the rest of the new name uninitialized (CVE-2026-141133). Its buffer is zeroed as well, so a copy
  that leaves bytes unwritten sends zeros.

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
10 (from 197 errors; plus the arrays and offset fields its `NGX_*_OF` lines make). ngx_http_request.c 42 (from 294 errors, see below). What is left: libc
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
- A pool block may hold only numbers and `_In_pool` pointers, so a struct whose pointers are `_Static` (the
  configuration's) or `_Unchecked` (back pointers) is refused as one, though it owns nothing: `ngx_http_connection_t`
  and the connection's log ctx are allocated in `__unsafe` helpers.
- A pointer reached through a field (`r->http_connection`) is not known to be in any pool, so the large header buffer
  lists (blocks of `c->pool` linked from `hc`) and the posted and postponed request lists are changed in `__unsafe`
  helpers.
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

This file holds CVE-2026-141132, a heap overflow in variable handling. In the port a value's bytes are set only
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

## The request

`ngx_http_request.c` is the HTTP/1 request lifetime: accepting a connection, reading the request line and headers
(into large header buffers when they do not fit), finalizing, terminating and freeing a request, keep-alive,
pipelining and lingering close. It holds CVE-2026-137663, a use after free in request finalization (a subrequest made while the body is discarded
inherits `discard_body` and drops the main request's count a second time). The port has nginx's fix (0cc54fb8c, 1.31.11:
only the main request discards).

What the checker proves here: every read of the header buffer is bounded by it. The parser's positions
(`r->request_start`, `r->uri_end` and the rest) are `_Unchecked` addresses in `types/ngx_http.h`, turned into bytes
only by `ngx_http_header_in_at`, whose result has `r->header_in`'s own bounds, so a stale position (one left from the
line before, or from a buffer the request moved off) stops the worker instead of being read. It also proves that
nothing in a request's pool is stored where it would outlive the pool: the large header buffers, the connection's
buffer and its log ctx are blocks of `c->pool`, and the request's `main`, `parent`, posted and postponed lists,
cleanups and header list are `_In_pool` blocks of `r->pool`. Handler bodies, the error log text and the request line
parser glue are checked code.

What stays trusted: the free itself. A request is the first block of its own pool, and
`ngx_http_request_pool_free` (the one place it is freed, called from `ngx_http_free_request`) destroys that pool. The
checker is not told that this frees `r`, so a use of `r` after `ngx_http_free_request`, or after a call that may reach
it (`ngx_http_close_request` once `r->main->count` is 0, `ngx_http_terminate_request`, `ngx_http_finalize_request`), is
not refused. nginx's reference count and `c->destroyed` are what keep it from one, as before; the use after free class
of CVE-2026-137663 is therefore not closed by this port (`cve/run.sh` reports it missed). Expressing it would need the request as an `_Owned` pointer
passed through every handler, which nginx's event handlers (`r` stored in `c->data`, reached again from each event)
do not allow without changing the event layer. The 42 `__unsafe` helpers are that free, the connection free, the pool
lists above, nginx's handlers stored into event and request fields, the `void *` conf and log data, the request
line's URI bytes (HTTP/2 and HTTP/3 point `uri_start` into a buffer of their own), and libc calls with no contract.

Changes in behaviour, none visible on the wire (`test/request.sh` compares 20 cases byte for byte):

- A freed buffer is marked with both of its pointers null (`start` and `end`, or `pos` and `last`), not one; nothing
  reads the other while the mark is set.
- A parser position past the header buffer stops the worker when it is read; nginx read on.
- `post_action` checks its length before reading its first byte (nginx read the NUL of an empty one).
- The keep-alive handler closes a connection with no buffer instead of following a null pointer (it cannot happen:
  a request was read into it).
- nginx's handlers (`ngx_http_block_reading` and the like) are stored as small wrappers that call them, so a handler
  field holds a different address; nothing in nginx compares them.

## The 2026 CVEs

nginx fixed ten memory bugs in 1.31.9 and 1.31.11. The compiler tree reduces each to a small Safe C program
(`clang/utils/safe-c/cve/nginx`). Here `cve/run.sh` does it on the real port: `cve/<id>.patch` takes the upstream fix
out again, and the script checks what Safe C then does with the port against `cve/expect.txt`. It works on a scratch
git worktree and exits 1 on a mismatch, on a patch that no longer applies, or while a CVE the reduction catches is
missed here. This branch started from 1.31.10, so the 1.31.11 fixes for the mp4 module and the request were taken in
first.

| CVE | File | Reduction | Port | How |
|---|---|---|---|---|
| 2026-141138 | mp4 module | stopped | bounded | the 8-byte duration write in `ngx_http_mp4_update_mdhd_atom` is checked code, and its IR has an upper bound check at that line (the atom buffer's `last`) |
| 2026-141133 | `ngx_file.c` | zeroed | zeroed | `ngx_get_full_name` allocates with `ngx_pcalloc`; the bytes a copy that stops at a NUL leaves are zeros |
| 2026-141132 | variables | stopped | rejected | linking the headers through `next` again is refused: `'header' is not in a pool, so nothing keeps it as long as 'next' is`. The overflow itself is in the fastcgi module, not ported |
| 2026-137663 | request | rejected | missed | the request free is a trusted helper, and `r->main` is a pointer that 35 unported http files read. The reduction's handles for `r->main` and `c->data` would change `ngx_http_request_t` for all of them |
| 2026-113425 | auth_http | rejected | missed | the auth_http connection keeps the session in `pc->data` (set in an `__unsafe` helper), and `ngx_mail_handler.c` frees the session unchecked |
| 2026-123007, 123633 | HTTP/2 | | not ported | |
| 2026-121810, 141135 | QUIC | | not ported | |
| 2026-141128 | OpenSSL | | not ported | |

The reduction's `rejected` for 137663 and 113425 refuses the back pointer itself (`'main' stores a borrow`, `'data'
stores a borrow`). Its fix, a `pool.h` handle, makes the bug run harmlessly (the stale handle finds nothing), so even
with that design the patch would build, and the gate could not show the catch at compile time.

## Run it

```sh
safe-c/build.sh safe      # nginx with ngx_file.c, the request, the variables, the mp4 and the auth_http modules built by safecc
safe-c/build.sh plain     # stock clang, for comparison
safe-c/check.sh           # the Safe C check of the five files (and ngx_safe_log.c), ownership on
safe-c/test/compare.sh    # serve every test MP4 at several ranges from both builds and compare the bytes
safe-c/test/mail.sh       # POP3 and SMTP logins through auth_http on both builds (or: mail.sh asan), compared byte for byte
safe-c/test/vars.sh       # 18 requests whose X-Vars header and access log use most variables, both builds (or: vars.sh asan)
safe-c/test/request.sh    # 20 request-lifetime cases (keep-alive, pipelining, bodies, large headers, 400/413/414, timeouts), both builds (or: request.sh asan)
safe-c/test/safe-log.sh   # the typed log formatter against ngx_snprintf, byte for byte
safe-c/cve/run.sh        # put each 2026 CVE back into the port and check what Safe C does with it (see below)
```

`SAFE_C_FLAGS="-mllvm -safe-c-ownership=false"` turns ownership checking off for either script. That is a reduced
mode: it lets through an integer passed where nginx's variadic `%V` reads a pointer, and `void *` callback casts.
