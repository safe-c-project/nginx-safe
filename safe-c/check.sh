#!/bin/bash
# Check ngx_http_mp4_module.c with -fsafe-c (no output files); extra args go to clang.
cd "$(dirname "$0")/.."
SAFECC=${SAFECC:-$HOME/git/llvm-project/.claude/worktrees/coawait/build.noindex/bin/clang}
export SDKROOT=${SDKROOT:-$(xcrun --show-sdk-path)}
exec $SAFECC -fsyntax-only -fsafe-c -ferror-limit=0 -pipe -O -Wall -Wextra -Wpointer-arith -Wconditional-uninitialized \
  -Wno-unused-parameter -Wno-deprecated-declarations -Werror -I safe-c/types \
  -isystem src/core -isystem src/event -isystem src/event/modules -isystem src/event/quic -isystem src/os/unix \
  -isystem objs-safe -isystem src/http -isystem src/http/modules ${SAFE_C_FLAGS--mllvm -safe-c-ownership=false} "$@" src/http/modules/ngx_http_mp4_module.c
