#!/bin/bash
# serve.sh <variant> <port> [start|stop]: run objs-<variant>/nginx in master mode, prefix /private/tmp-ish run dir.
# Master mode so a worker that dies (Safe C trap, ASan abort) is logged and respawned.
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
V=$1; PORT=$2; CMD=${3:-start}
RUN=${RUN_DIR:-$R/safe-c/test/run}/$V; mkdir -p "$RUN/logs"
WWW=${WWW:-$R/safe-c/test/www}
if [ "$CMD" = stop ]; then [ -f "$RUN/logs/nginx.pid" ] && kill "$(cat "$RUN/logs/nginx.pid")" 2>/dev/null; sleep 0.3; exit 0; fi
cat > "$RUN/nginx.conf" <<C
worker_processes 1;
error_log logs/error.log info;
pid logs/nginx.pid;
events { worker_connections 64; }
http {
  access_log off;
  server {
    listen 127.0.0.1:$PORT;
    root $WWW;
    location / { mp4; mp4_buffer_size 64k; mp4_max_buffer_size 4m; }
  }
}
C
: > "$RUN/logs/error.log"
ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0} "$R/objs-$V/nginx" -p "$RUN" -c "$RUN/nginx.conf"
sleep 0.3
