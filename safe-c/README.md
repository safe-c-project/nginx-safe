# nginx in Safe C: mp4 module and ngx_file.c

This branch ports `src/http/modules/ngx_http_mp4_module.c` and `src/core/ngx_file.c` to
[Safe C](https://github.com/safe-c-project/safe-c). With ownership checking on, both compile with no errors: no use
after free, no pointer outliving its pool, no out of bounds access outside `__unsafe` helpers. nginx's other files are
unchanged, except that ngx_file.c's temp number globals now live in `ngx_cycle.c`.

How the port works:

- Pool pointers are marked `_In_pool` / `_In_pool_of(p)` (see the
  [pool examples](https://github.com/safe-c-project/safe-c/tree/main/clang/utils/safe-c/pools)).
- `types/` restates the nginx structs and functions the files use, with bounds, nullability and pool marks:
  `ngx_core.h` for core headers, `ngx_http.h` for http ones.
- `src/core/ngx_safe_c.h` defines the annotations as nothing for a compiler without `-fsafe-c`.
- What the checker can't follow is in small `__unsafe` helpers, each with a comment saying why: nginx's variadic
  logging, opening a file whose name and log live outside the request pool, `ngx_directio_on`, file names whose NUL
  sits past their count, untyped `ngx_array_t` elements, conf fields found by offset.
- `ngx_get_full_name` copies the name's bytes and then writes the NUL; `ngx_cpystrn` stopped at a NUL inside the name
  and left the rest of the new name uninitialized.

## Run it

```sh
safe-c/build.sh safe      # nginx with ngx_file.c and the mp4 module built by safecc
safe-c/build.sh plain     # stock clang, for comparison
safe-c/check.sh           # the Safe C check of both files (SAFE_C_FLAGS="" turns ownership checking on)
safe-c/test/compare.sh    # serve every test MP4 at several ranges from both builds and compare the bytes
```
