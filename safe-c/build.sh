#!/bin/bash
# Build one nginx variant into objs-<variant>: plain | asan | safe.
# Only safe differs in the rules of SAFE_FILES, compiled with -fsafe-c,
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
 --without-http_upstream_hash_module --without-http_userid_module --with-http_auth_request_module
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
# The Safe C files, each with the include variables of its Makefile rule.
SAFE_FILES="src/core/ngx_safe_log:CORE src/mail/ngx_mail_handler:MAIL src/mail/ngx_mail_auth_http_module:MAIL
 src/mail/ngx_mail_proxy_module:MAIL src/http/ngx_http_request:HTTP
 src/http/ngx_http_request_body:HTTP"
if [ $V = safe ]; then
  # Rewrite the compile rules of the Safe C files (once; the rewrite is idempotent). -I becomes
  # -isystem so nginx's headers are trusted declarations; safe-c/types holds the types files.
  n=0
  for e in $SAFE_FILES; do
    f=${e%%:*}; k=${e##*:}; n=$((n+1))
    F=$f K=$k perl -0pi -e 'my ($f,$k)=($ENV{F},$ENV{K}); my $i = $k eq "CORE" ? q{$(CORE_INCS)} : qq{\$(CORE_INCS) \$(${k}_INCS)};
      my $qi = quotemeta($i); my $qf = quotemeta("objs-safe/$f.o");
      s{\$\(CC\) -c \$\(CFLAGS\) $qi \\\n(\t\t-o $qf)}{\$(CC) -c \$(CFLAGS) -fsafe-c \$(SAFE_C_FLAGS) -I safe-c/types -iquote src/core \$(subst -I ,-isystem ,$i) \\\n$1}' objs-$V/Makefile
  done
  [ $(grep -c -- '-fsafe-c' objs-$V/Makefile) = $n ] || { echo "rule rewrite failed"; exit 1; }
fi
# make does not know the Safe C files read the types files and the shared headers; rebuild
# them when one of those is newer (a stale object kept an old types file's checks).
for e in $SAFE_FILES; do
  o=objs-$V/${e%%:*}.o
  if [ -f "$o" ] && [ -n "$(find safe-c/types src/core/ngx_safe_c.h src/core/ngx_safe_types.h \
       src/core/ngx_safe_log.h src/mail/ngx_mail_safe.h src/http/ngx_http_safe.h -newer "$o" 2>/dev/null)" ]; then
    rm -f "$o"
  fi
done
# Ownership checking is on. SAFE_C_FLAGS="-mllvm -safe-c-ownership=false" is a reduced mode: without
# ownership an integer passed where a variadic %V reads a pointer, or a void * callback cast, is not refused.
SAFE_C_FLAGS=${SAFE_C_FLAGS-}
# CC on the command line so a changed SAFECC takes effect without configuring again.
make -j8 -f objs-$V/Makefile CC="$CC" SAFE_C_FLAGS="$SAFE_C_FLAGS"
