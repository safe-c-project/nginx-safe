#!/bin/bash
# Check the Safe C files with -fsafe-c (no output files); extra args go to clang.
# SAFE_C_FILES picks the files (default: all of them). Ownership checking is on; SAFE_C_FLAGS="-mllvm -safe-c-ownership=false"
# is a reduced mode that lets through what only ownership refuses (an integer where %V reads a pointer, void * callback casts).
cd "$(dirname "$0")/.."
SAFECC=${SAFECC:-$HOME/git/llvm-project/.claude/worktrees/agent-ab6f427773b241060/build.noindex/bin/clang}
export SDKROOT=${SDKROOT:-$(xcrun --show-sdk-path)}
FILES=${SAFE_C_FILES:-src/core/ngx_file.c src/core/ngx_safe_log.c src/http/modules/ngx_http_mp4_module.c src/mail/ngx_mail_auth_http_module.c}
exec $SAFECC -fsyntax-only -fsafe-c -ferror-limit=0 -pipe -O -Wall -Wextra -Wpointer-arith -Wconditional-uninitialized \
  -Wno-unused-parameter -Wno-deprecated-declarations -Werror -I safe-c/types -iquote src/core \
  -isystem src/core -isystem src/event -isystem src/event/modules -isystem src/event/quic -isystem src/os/unix \
  -isystem objs-safe -isystem src/http -isystem src/http/modules -isystem src/mail ${SAFE_C_FLAGS-} "$@" $FILES
