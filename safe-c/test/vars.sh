#!/bin/bash
# vars.sh [variant]: send the same ordinary requests to plain nginx and to objs-<variant>/nginx (default
# safe), one after the other on the same port, and compare, byte for byte, the responses (whose X-Vars
# header is built from variables) and the access log lines (a log_format of most of nginx's variables).
# Values that change from run to run (times, pid, request id, client port) go to a second log whose
# digits are masked before comparing. All on 127.0.0.1. Prints one table row per case.
set -uo pipefail
T=$(cd "$(dirname "$0")" && pwd); R=$(cd "$T/../.." && pwd)
B=${1:-safe}
# a missing build must fail the run, not compare an empty response with an empty response
for v in plain "$B"; do [ -x "$R/objs-$v/nginx" ] || { echo "no objs-$v/nginx" >&2; exit 1; }; done
P=18300
OUT=$T/out/vars; rm -rf "$OUT"; mkdir -p "$OUT"
LONG=$(printf 'v%.0s' $(seq 1 4000))
CASES="plain args args_empty args_long cookies dup_header empty_header no_host quoted post head
notfound long_header map map_upper map_empty keepalive redirect"

run() {
  local v=$1 d=$T/run/vars-$1
  rm -rf "$d"; mkdir -p "$d/logs"
  cat > "$d/nginx.conf" <<C
worker_processes 1;
error_log logs/error.log info;
pid logs/nginx.pid;
events { worker_connections 64; }
http {
  log_format vars '\$request|\$request_method|\$uri|\$args|\$is_args|\$request_uri|\$arg_x|\$arg_y|\$arg_empty|\$query_string|\$document_uri|\$host|\$http_host|\$http_user_agent|\$http_referer|\$http_x_forwarded_for|\$http_cookie|\$cookie_a|\$cookie_b|\$cookie_missing|\$http_x_foo|\$http_x_empty|\$http_x_long|\$content_length|\$content_type|\$remote_addr|\$binary_remote_addr|\$server_addr|\$server_port|\$server_protocol|\$scheme|\$https|\$request_port|\$is_request_port|\$server_name|\$document_root|\$realpath_root|\$request_filename|\$status|\$body_bytes_sent|\$bytes_sent|\$request_length|\$sent_http_content_type|\$sent_http_content_length|\$sent_http_location|\$sent_http_last_modified|\$sent_http_connection|\$sent_http_keep_alive|\$sent_http_transfer_encoding|\$sent_http_x_vars|\$sent_http_x_missing|\$sent_trailer_x|\$request_completion|\$connection_requests|\$pipe|\$nginx_version|\$hostname|\$proxy_protocol_addr|\$proxy_protocol_port|\$remote_user|\$request_body|\$request_body_file|\$mapped|\$limit_rate';
  log_format dyn '\$msec|\$time_local|\$time_iso8601|\$request_time|\$connection_time|\$pid|\$connection|\$request_id|\$remote_port';
  access_log logs/vars.log vars;
  access_log logs/dyn.log dyn;
  map \$arg_m \$mapped { default "none"; foo "is foo"; "" "is empty"; bar "is bar"; }
  server {
    listen 127.0.0.1:$P;
    server_name vars.test;
    root $W;
    add_header X-Vars "\$uri \$args \$arg_x \$http_host \$cookie_a \$remote_addr \$request_method \$host \$request_uri \$is_args \$content_length \$http_x_foo \$http_cookie \$mapped \$server_name \$scheme" always;
  }
}
C
  ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0} "$R/objs-$v/nginx" -p "$d" -c "$d/nginx.conf"
  sleep 0.5
}

stop() { kill "$(cat "$T/run/vars-$1/logs/nginx.pid")" 2>/dev/null; sleep 0.5; }

# req <case>: the case's request(s); the response with its headers, Date dropped (it changes)
req() {
  local u=http://127.0.0.1:$P c="curl -s -i --max-time 5 -H Host:vars.test -H User-Agent:vars"
  case $1 in
    plain)        $c "$u/" ;;
    args)         $c "$u/a.html?x=1&y=two&x=3&empty=" ;;
    args_empty)   $c "$u/a.html?" ;;
    args_long)    $c "$u/a.html?x=$LONG&y=1" ;;
    cookies)      $c -H "Cookie: a=1; b=2" -H "Cookie: c=3; a=4" "$u/" ;;
    dup_header)   $c -H "X-Foo: one" -H "x-FOO: two" -H "X-Foo: three" -H "Referer: http://r.test/" "$u/" ;;
    empty_header) $c -H "X-Empty;" -H "X-Foo;" -H "X-Forwarded-For: 10.0.0.1" -H "X-Forwarded-For: 10.0.0.2" "$u/" ;;
    no_host)      curl -s -i --max-time 5 -0 -H Host: -H User-Agent:vars "$u/a.html" ;;
    quoted)       $c "$u/p%20q%2Fr.html?z=%41&x=a%20b" ;;
    post)         $c -X POST -H "Content-Type: text/plain" --data-binary "body bytes" "$u/a.html" ;;
    head)         $c -I "$u/a.html?x=h" ;;
    notfound)     $c "$u/missing?x=1" ;;
    long_header)  $c -H "X-Long: $LONG$LONG" -H "X-Foo: $LONG" "$u/" ;;
    map)          $c "$u/?m=foo" ;;
    map_upper)    $c "$u/?m=BaR" ;;
    map_empty)    $c "$u/?m=" ;;
    keepalive)    $c "$u/?x=1" "$u/a.html?x=2" ;;
    redirect)     $c "$u/dir?x=1" ;;
  esac | LC_ALL=C grep -av '^Date: '
}

# one root for both, with fixed times, so Last-Modified, ETag and the paths are the same
W=$T/run/vars-www; rm -rf "$W"; mkdir -p "$W/dir"
printf 'hello\n' > "$W/index.html"; printf 'a\n' > "$W/a.html"; printf 'd\n' > "$W/dir/index.html"
touch -t 202601010000 "$W/index.html" "$W/a.html" "$W/dir/index.html"

for v in plain "$B"; do
  run $v
  for c in $CASES; do
    n=$(wc -l < "$T/run/vars-$v/logs/vars.log"); m=$(wc -l < "$T/run/vars-$v/logs/dyn.log")
    req $c > "$OUT/$c.$v.resp"
    sleep 0.1
    tail -n +$((n+1)) "$T/run/vars-$v/logs/vars.log" > "$OUT/$c.$v.log"
    tail -n +$((m+1)) "$T/run/vars-$v/logs/dyn.log" > "$OUT/$c.$v.dyn"
  done
  stop $v
done

# digits (and hex) of the values that change from run to run are masked
norm() { cat "$1"; }
mask() { LC_ALL=C sed -E 's/[0-9a-f]/N/g' "$1"; }
same=0; total=0
for c in $CASES; do
  total=$((total+1)); r=ok
  cmp -s <(norm "$OUT/$c.plain.resp") <(norm "$OUT/$c.$B.resp") || r="resp DIFF"
  cmp -s <(norm "$OUT/$c.plain.log") <(norm "$OUT/$c.$B.log") || r="$r log DIFF"
  cmp -s <(mask "$OUT/$c.plain.dyn") <(mask "$OUT/$c.$B.dyn") || r="$r dyn DIFF"
  [ -s "$OUT/$c.plain.log" ] || r="$r no log"
  [ "$r" = ok ] && same=$((same+1))
  echo "$c | $(wc -c < "$OUT/$c.$B.resp" | tr -d ' ') bytes | $r"
done
echo "match $same/$total"
# the exit status says whether the builds matched with no trap (the pipeline's grep
# status was the exit status before, 1 when there was no trap)
traps=$(LC_ALL=C grep -h "exited on signal\|Bounds\|AddressSanitizer\|\[alert\]\|\[emerg\]" \
  "$T/run/vars-plain/logs/error.log" "$T/run/vars-$B/logs/error.log")
[ -z "$traps" ] || { echo "$traps" | head; exit 1; }
[ $same = $total ]
