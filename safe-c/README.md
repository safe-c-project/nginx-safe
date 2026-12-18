# nginx's mp4 module in Safe C

This branch ports `src/http/modules/ngx_http_mp4_module.c` to [Safe C](https://github.com/safe-c-project/safe-c).
With ownership checking on, the module compiles with no errors: no use after free, no pointer outliving its pool,
no out of bounds access outside `__unsafe` helpers. nginx's other files are unchanged.

How the port works:

- Pool pointers are marked `_In_pool` / `_In_pool_of(p)` (see the
  [pool examples](https://github.com/safe-c-project/safe-c/tree/main/clang/utils/safe-c/pools)).
- `types/` restates the nginx structs and functions the module uses, with bounds, nullability and pool marks.
- What the checker can't follow is in small `__unsafe` helpers, each with a comment saying why: nginx's variadic
  logging, opening a file whose name and log live outside the request pool, `ngx_directio_on`.

## Run it

```sh
safe-c/build.sh safe      # nginx with the module built by safecc
safe-c/build.sh plain     # stock clang, for comparison
safe-c/check.sh           # the Safe C check of the module (SAFE_C_FLAGS="" turns ownership checking on)
safe-c/test/compare.sh    # serve every test MP4 at several ranges from both builds and compare the bytes
```
