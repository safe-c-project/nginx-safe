#!/bin/bash
# Check the Safe C files with -fsafe-c (no output files); extra args go to clang.
# SAFE_C_FILES picks the files (default: all of them). Ownership checking is on; SAFE_C_FLAGS="-mllvm -safe-c-ownership=false"
# is a reduced mode that lets through what only ownership refuses (an integer where %V reads a pointer, void * callback casts).
cd "$(dirname "$0")/.."
SAFECC=${SAFECC:-$HOME/git/llvm-project/.claude/worktrees/agent-ab6f427773b241060/build.noindex/bin/clang}
export SDKROOT=${SDKROOT:-$(xcrun --show-sdk-path)}
FILES=${SAFE_C_FILES:-src/core/ngx_safe_log.c src/mail/ngx_mail_handler.c src/mail/ngx_mail_auth_http_module.c src/mail/ngx_mail_proxy_module.c src/http/ngx_http_request.c src/http/ngx_http_request_body.c}
# Log arguments carry raw pointers in an integer, so only ngx_safe_log.h/.c may build them; checked
# code that writes one itself could turn an integer into a pointer inside the formatter.
if grep -n "ngx_safe_arg_t\|NGX_SAFE_ARG_[A-Z]" $(printf "%s\n" $FILES | grep -v ngx_safe_log); then
  echo "error: build log arguments with the NGX_SAFE_* macros, not by hand" >&2; exit 1
fi
# SAFE_C_ACTION replaces -fsyntax-only (safe-c/cve/run.sh emits IR to see where bounds checks are)
exec $SAFECC ${SAFE_C_ACTION:--fsyntax-only} -fsafe-c -ferror-limit=0 -pipe -O -Wall -Wextra -Wpointer-arith -Wconditional-uninitialized \
  -Wno-unused-parameter -Wno-deprecated-declarations -Werror -I safe-c/types -iquote src/core \
  -isystem src/core -isystem src/event -isystem src/event/modules -isystem src/event/quic -isystem src/os/unix \
  -isystem objs-safe -isystem src/http -isystem src/http/modules -isystem src/mail ${SAFE_C_FLAGS-} "$@" $FILES
