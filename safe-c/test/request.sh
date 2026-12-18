#!/bin/bash
# request.sh [variant]: ordinary request-lifetime cases (keep-alive, pipelining, request bodies, large
# headers, client errors, lingering close, timeouts) sent to plain nginx and to objs-<variant>/nginx
# (default safe), one after the other on the same port. Compares, byte for byte, each case's raw
# response (Date dropped) and the error log lines it caused (digits masked), then greps the logs for
# traps and ASan reports. All on 127.0.0.1. Prints one table row per case.
set -uo pipefail
T=$(cd "$(dirname "$0")" && pwd); R=$(cd "$T/../.." && pwd)
B=${1:-safe}
# a missing build must fail the run, not compare an empty response with an empty response
for v in plain "$B"; do [ -x "$R/objs-$v/nginx" ] || { echo "no objs-$v/nginx" >&2; exit 1; }; done
P=18400
OUT=$T/out/request; rm -rf "$OUT"; mkdir -p "$OUT"
CASES="keepalive pipelined body_length body_chunked early_close early_close_body large_headers
large_request_line bad_request uri_too_long body_too_large lingering_close head http10 http10_keepalive
expect_continue slow_header header_timeout keepalive_idle keepalive_timeout"
run() {
  local v=$1 d=$T/run/request-$1
  rm -rf "$d"; mkdir -p "$d/logs"
  # small buffers and short timeouts so the large header buffers, lingering close and the timers
  # run with ordinary requests. A POST to a static file is refused with 405 after its body is
  # discarded (this build has no module that reads a body).
  cat > "$d/nginx.conf" <<C
worker_processes 1;
error_log logs/error.log info;
pid logs/nginx.pid;
events { worker_connections 64; }
http {
  log_format lt '\$request|\$status|\$body_bytes_sent|\$request_length|\$connection_requests|\$request_completion|\$pipe';
  access_log logs/access.log lt;
  client_header_buffer_size 1k;
  large_client_header_buffers 4 8k;
  client_header_timeout 1s;
  client_body_timeout 1s;
  keepalive_timeout 1s;
  lingering_timeout 1s;
  client_max_body_size 1k;
  server {
    listen 127.0.0.1:$P;
    server_name request.test;
    root $W;
  }
}
C
  ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0} "$R/objs-$v/nginx" -p "$d" -c "$d/nginx.conf"
  sleep 0.5
}
stop() { kill "$(cat "$T/run/request-$1/logs/nginx.pid")" 2>/dev/null; sleep 0.5; }
# raw <part> [<pause> <part>]...: send the parts on one connection with a pause (seconds) between
# them, then print what the server sends until it closes (at most 6 s)
raw() {
  local out=""
  exec 3<>"/dev/tcp/127.0.0.1/$P" || return
  printf '%b' "$1" >&3; shift
  while [ $# -ge 2 ]; do sleep "$1"; printf '%b' "$2" >&3 2>/dev/null; shift 2; done
  # a reset after the response (nginx closing with unread bytes) is not an error here
  IFS= read -r -t 6 -d '' out <&3 2>/dev/null
  printf '%s' "$out"
  exec 3<&-
}
# early <part>: send the part and close without reading, as a client that goes away
early() {
  exec 3<>"/dev/tcp/127.0.0.1/$P" || return
  printf '%b' "$1" >&3
  sleep 0.2
  exec 3<&-
  sleep 0.3
}
H='Host: request.test\r\n'
X3000=$(printf 'x%.0s' $(seq 1 3000)); X2000=${X3000:0:2000}
U1500=$(printf 'u%.0s' $(seq 1 1500)); U8187=$(printf 'u%.0s' $(seq 1 8187))
B500=$(printf 'b%.0s' $(seq 1 500)); B3000=$(printf 'b%.0s' $(seq 1 3000))
req() {
  local u=http://127.0.0.1:$P c="curl -s -i --max-time 6 -H Host:request.test"
  case $1 in
    keepalive)          $c "$u/" "$u/a.html" "$u/missing" ;;
    pipelined)          raw "GET / HTTP/1.1\r\n$H\r\nGET /a.html HTTP/1.1\r\n$H\r\nHEAD /a.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    body_length)        raw "POST /a.html HTTP/1.1\r\n${H}Content-Length: 10\r\n\r\n0123456789GET /a.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    body_chunked)       raw "POST /a.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nGET /a.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    early_close)        early "GET / HTTP/1.1\r\n$H" ;;
    early_close_body)   early "POST /a.html HTTP/1.1\r\n${H}Content-Length: 100\r\n\r\n0123456789" ;;
    # the first request's header does not fit client_header_buffer_size; the pipelined one is then
    # read from the large buffer the first left behind
    large_headers)      raw "GET /a.html HTTP/1.1\r\n${H}X-Big: $X3000\r\n\r\nGET / HTTP/1.1\r\n${H}X-Big: $X2000\r\nConnection: close\r\n\r\n" ;;
    large_request_line) raw "GET /$U1500 HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    bad_request)        raw "GARBAGE\r\n\r\n" ;;
    # exactly fills the 8k large buffer: unread bytes would make the close a reset that drops the 414
    uri_too_long)       raw "GET /$U8187" ;;
    body_too_large)     $c -X POST -H "Expect:" --data-binary "$B3000" "$u/a.html" ;;
    # 413 before the body is read: nginx keeps reading (lingering) while the client still sends
    lingering_close)    raw "POST /a.html HTTP/1.1\r\n${H}Content-Length: 3000\r\n\r\n$B500" 0.3 "$B500" 0.3 "$B500" ;;
    head)               $c -I "$u/a.html" ;;
    http10)             raw "GET /a.html HTTP/1.0\r\n\r\n" ;;
    http10_keepalive)   raw "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /a.html HTTP/1.0\r\n\r\n" ;;
    expect_continue)    $c -X POST -H "Expect: 100-continue" --data-binary "$B500" "$u/a.html" ;;
    # client_header_timeout is 1 s: a slow client that sends the header within it, and one that stops
    slow_header)        raw "GET /a.html HTTP/1.1\r\n" 0.2 "$H" 0.2 "Connection: close\r\n" 0.2 "\r\n" ;;
    header_timeout)     raw "GET /a.html HTTP/1.1\r\n" 1.6 "$H\r\n" ;;
    # an idle keep-alive connection gives its buffer back to the pool; the next request gets a new
    # one, and keepalive_timeout (1 s) closes a connection that sends none
    keepalive_idle)     raw "GET / HTTP/1.1\r\n$H\r\n" 0.5 "GET /a.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    keepalive_timeout)  raw "GET / HTTP/1.1\r\n$H\r\n" ;;
  esac | LC_ALL=C grep -av '^Date: '
}
# one root for both, with fixed times, so Last-Modified and ETag are the same
W=$T/run/request-www; rm -rf "$W"; mkdir -p "$W"
printf 'hello\n' > "$W/index.html"; printf 'a\n' > "$W/a.html"
touch -t 202601010000 "$W/index.html" "$W/a.html"
for v in plain "$B"; do
  run $v
  for c in $CASES; do
    e=$T/run/request-$v/logs/error.log; n=$(wc -l < "$e")
    req $c > "$OUT/$c.$v.resp"
    sleep 0.3
    # the lines the case caused, without times, pids and connection numbers
    tail -n +$((n+1)) "$e" | LC_ALL=C grep -v '\[notice\]' | LC_ALL=C sed -E 's/[0-9]+/N/g' > "$OUT/$c.$v.log"
  done
  stop $v
done
same=0; total=0
for c in $CASES; do
  total=$((total+1)); r=""
  cmp -s "$OUT/$c.plain.resp" "$OUT/$c.$B.resp" || r="resp DIFF"
  cmp -s "$OUT/$c.plain.log" "$OUT/$c.$B.log" || r="$r log DIFF"
  # a server that is down matches the other only by accident; three cases get no response
  case $c in early_close|early_close_body|header_timeout) ;; *) [ -s "$OUT/$c.plain.resp" ] || r="$r no response" ;; esac
  [ -z "$r" ] && { r=ok; same=$((same+1)); }
  echo "$c | $(head -1 "$OUT/$c.plain.resp" | tr -d '\r') | $(wc -c < "$OUT/$c.$B.resp" | tr -d ' ') bytes | $r"
done
echo "match $same/$total"
traps=$(LC_ALL=C grep -h "exited on signal\|Bounds\|panicked\|AddressSanitizer\|\[alert\]\|\[emerg\]" \
  "$T/run/request-plain/logs/error.log" "$T/run/request-$B/logs/error.log")
[ -z "$traps" ] || { echo "$traps" | head; exit 1; }
[ $same = $total ]
