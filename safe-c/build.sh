#!/bin/bash
# Build one nginx variant into objs-<variant>: plain | asan | safe.
# Only safe differs in six rules: ngx_file.c, ngx_safe_log.c, ngx_http_variables.c, ngx_http_request.c,
# ngx_http_mp4_module.c and ngx_mail_auth_http_module.c are compiled with -fsafe-c,
# nginx's own headers passed as -isystem (trusted, like a library) plus safe-c/types (the types file).
set -euo pipefail
cd "$(dirname "$0")/.."
V=${1:?plain|asan|safe}
SAFECC=${SAFECC:-$HOME/git/llvm-project/.claude/worktrees/agent-ab6f427773b241060/build.noindex/bin/clang}
# The fork clang has no default SDK; point it at the system one.
export SDKROOT=${SDKROOT:-$(xcrun --show-sdk-path)}
CONF="--with-mail --with-http_mp4_module --without-http_rewrite_module --without-http_gzip_module
 --without-http_proxy_module --without-http_fastcgi_module --without-http_uwsgi_module
 --without-http_scgi_module --without-http_grpc_module --without-http_memcached_module
 --without-http_upstream_hash_module --without-http_ssi_module --without-http_userid_module
 --without-http_auth_basic_module --without-http_mirror_module"
case $V in
  plain) CC=/usr/bin/clang; EXTRA="" ;;
  asan)  CC=/usr/bin/clang; EXTRA="--with-cc-opt=-fsanitize=address -fno-omit-frame-pointer" ;;
  safe)  CC=$SAFECC; EXTRA="" ;;
  *) echo "bad variant $V"; exit 2 ;;
esac
if [ ! -f objs-$V/Makefile ]; then
  if [ $V = asan ]; then
    auto/configure $CONF --builddir=objs-$V --with-cc=$CC \
      --with-cc-opt="-fsanitize=address -fno-omit-frame-pointer" --with-ld-opt="-fsanitize=address" >/dev/null
  else
    auto/configure $CONF --builddir=objs-$V --with-cc=$CC >/dev/null
  fi
fi
if [ $V = safe ]; then
  # Rewrite the compile rules of the Safe C files (once; the rewrite is idempotent). -I becomes
  # -isystem so nginx's headers are trusted declarations; safe-c/types holds the types files.
  perl -0pi -e 's{\$\(CC\) -c \$\(CFLAGS\) \$\(CORE_INCS\) \$\(HTTP_INCS\) \\\n(\t\t-o objs-safe/src/http/modules/ngx_http_mp4_module\.o)}{\$(CC) -c \$(CFLAGS) -fsafe-c \$(SAFE_C_FLAGS) -I safe-c/types -iquote src/core \$(subst -I ,-isystem ,\$(CORE_INCS) \$(HTTP_INCS)) \\\n$1}' objs-$V/Makefile
  perl -0pi -e 's{\$\(CC\) -c \$\(CFLAGS\) \$\(CORE_INCS\) \\\n(\t\t-o objs-safe/src/core/ngx_file\.o)}{\$(CC) -c \$(CFLAGS) -fsafe-c \$(SAFE_C_FLAGS) -I safe-c/types -iquote src/core \$(subst -I ,-isystem ,\$(CORE_INCS)) \\\n$1}' objs-$V/Makefile
  perl -0pi -e 's{\$\(CC\) -c \$\(CFLAGS\) \$\(CORE_INCS\) \\\n(\t\t-o objs-safe/src/core/ngx_safe_log\.o)}{\$(CC) -c \$(CFLAGS) -fsafe-c \$(SAFE_C_FLAGS) -I safe-c/types -iquote src/core \$(subst -I ,-isystem ,\$(CORE_INCS)) \\\n$1}' objs-$V/Makefile
  perl -0pi -e 's{\$\(CC\) -c \$\(CFLAGS\) \$\(CORE_INCS\) \$\(MAIL_INCS\) \\\n(\t\t-o objs-safe/src/mail/ngx_mail_auth_http_module\.o)}{\$(CC) -c \$(CFLAGS) -fsafe-c \$(SAFE_C_FLAGS) -I safe-c/types -iquote src/core \$(subst -I ,-isystem ,\$(CORE_INCS) \$(MAIL_INCS)) \\\n$1}' objs-$V/Makefile
  perl -0pi -e 's{\$\(CC\) -c \$\(CFLAGS\) \$\(CORE_INCS\) \$\(HTTP_INCS\) \\\n(\t\t-o objs-safe/src/http/ngx_http_variables\.o)}{\$(CC) -c \$(CFLAGS) -fsafe-c \$(SAFE_C_FLAGS) -I safe-c/types -iquote src/core \$(subst -I ,-isystem ,\$(CORE_INCS) \$(HTTP_INCS)) \\\n$1}' objs-$V/Makefile
  perl -0pi -e 's{\$\(CC\) -c \$\(CFLAGS\) \$\(CORE_INCS\) \$\(HTTP_INCS\) \\\n(\t\t-o objs-safe/src/http/ngx_http_request\.o)}{\$(CC) -c \$(CFLAGS) -fsafe-c \$(SAFE_C_FLAGS) -I safe-c/types -iquote src/core \$(subst -I ,-isystem ,\$(CORE_INCS) \$(HTTP_INCS)) \\\n$1}' objs-$V/Makefile
  [ $(grep -c -- '-fsafe-c' objs-$V/Makefile) = 6 ] || { echo "rule rewrite failed"; exit 1; }
fi
# make does not know the Safe C files read the types files and the shared headers; rebuild
# them when one of those is newer (a stale object kept an old types file's checks).
for o in src/core/ngx_file src/core/ngx_safe_log src/http/ngx_http_variables src/http/ngx_http_request \
         src/http/modules/ngx_http_mp4_module src/mail/ngx_mail_auth_http_module; do
  o=objs-$V/$o.o
  if [ -f "$o" ] && [ -n "$(find safe-c/types src/core/ngx_safe_c.h src/core/ngx_safe_types.h \
       src/core/ngx_safe_log.h src/http/ngx_http_variables_tables.h \
       src/http/ngx_http_request_tables.h -newer "$o")" ]; then
    rm -f "$o"
  fi
done
# Ownership checking is on. SAFE_C_FLAGS="-mllvm -safe-c-ownership=false" is a reduced mode: without
# ownership an integer passed where a variadic %V reads a pointer, or a void * callback cast, is not refused.
SAFE_C_FLAGS=${SAFE_C_FLAGS-}
# CC on the command line so a changed SAFECC takes effect without configuring again.
make -j8 -f objs-$V/Makefile CC="$CC" SAFE_C_FLAGS="$SAFE_C_FLAGS"
