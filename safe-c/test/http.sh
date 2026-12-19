#!/bin/bash
# http.sh: run the HTTP request cases through objs-plain, objs-safe and objs-asan nginx and compare,
# byte for byte, what each client gets back and what the access log says. Ordinary protocol use only,
# all on 127.0.0.1. Covers static files, keepalive, pipelining, request bodies, subrequests (SSI and
# auth_request, and SSI made while a body is discarded), large header buffers, 400/404/405/413/500 paths and clients closing mid-request.
# Request bodies (ngx_http_request_body.c): a second server reads every body (client_body_early_read) and
# echoes a body kept in memory in X-Body; content-length and chunked, small, to a temp file, split over
# writes, pipelined after the body, 100-continue, 413, 400, 408 and closing mid-body; the first server
# discards bodies (404, 405 + error_page, 413), keepalive after each.
# Prints one table row per case; exits nonzero on any difference, trap or ASan report.
set -uo pipefail
T=$(cd "$(dirname "$0")" && pwd); R=$(cd "$T/../.." && pwd)
VARIANTS="plain safe asan"
for v in $VARIANTS; do [ -x "$R/objs-$v/nginx" ] || { echo "no objs-$v/nginx" >&2; exit 1; }; done
OUT=$T/out/http; rm -rf "$OUT"; mkdir -p "$OUT"
# one www for all builds, so mtimes and ETags are the same
W=$T/run/http-www; rm -rf "$W"; mkdir -p "$W/sub"
printf 'hello\n' > "$W/index.html"
head -c 70000 /dev/zero | tr '\0' 'x' > "$W/big.txt"
printf 'ok\n' > "$W/allow"
printf 'A<!--# include virtual="/sub/part.txt" -->B<!--# include virtual="/missing" -->C\n' > "$W/page.shtml"
printf 'part\n' > "$W/sub/part.txt"

run() {
  local v=$1 p=$2 d=$T/run/http-$1
  rm -rf "$d"; mkdir -p "$d/logs"
  cat > "$d/nginx.conf" <<C
worker_processes 1;
error_log logs/error.log info;
pid logs/nginx.pid;
events { worker_connections 64; }
http {
  log_format t '\$request|\$uri|\$args|\$status|\$body_bytes_sent|\$request_length|\$http_x_t';
  access_log logs/access.log t;
  # whether the body went to a temp file (the file's name differs per build)
  map \$request_body_file \$rbf { "" mem; default file; }
  log_format b '\$request|\$status|\$request_length|\$http_x_t|\$request_body|\$rbf';
  client_header_buffer_size 1k;
  large_client_header_buffers 4 2k;
  client_max_body_size 100;
  keepalive_timeout 1s;
  lingering_timeout 1s;
  client_header_timeout 2s;
  client_body_timeout 2s;
  server {
    listen 127.0.0.1:$p;
    root $W;
    location /ssi/ { ssi on; ssi_types *; alias $W/; }
    location /guarded/ { auth_request /allow; alias $W/; }
    location /broken/ { auth_request /nothere; alias $W/; }
    location = /allow { }
    # a POST to a static file is 405 after its body is discarded; the error page is an SSI page,
    # so its include subrequests are made while the body is still being discarded
    location /discard/ { alias $W/; error_page 405 = /ssi/page.shtml; }
    # a larger body discarded in several reads of the discard buffer, then keepalive
    location /bigdisc/ { client_max_body_size 100k; }
  }
  # reads every request body before the phases run; a small buffer so larger bodies go to a temp file
  server {
    listen 127.0.0.1:$((p+10));
    root $W;
    client_body_early_read 1;
    client_body_buffer_size 1k;
    client_max_body_size 10k;
    client_body_temp_path $d/body_temp;
    access_log logs/access.log b;
    add_header X-Body "\$request_body" always;
  }
}
C
  ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0}:log_path=$d/logs/asan \
    "$R/objs-$v/nginx" -p "$d" -c "$d/nginx.conf"
}

stop() { local d=$T/run/http-$1; kill "$(cat "$d/logs/nginx.pid")" 2>/dev/null; }

# send <port> <step>...: each step is bytes to send (printf escapes) or "@<seconds>" to wait or
# "#" to close at once; reads until the server closes or 3 s pass, and prints what came back
send() {
  perl -MIO::Socket::INET -MIO::Select -e '
    $SIG{PIPE}="IGNORE"; my $p=shift;
    my $s=IO::Socket::INET->new(PeerAddr=>"127.0.0.1",PeerPort=>$p) or die "connect: $!";
    for my $a (@ARGV) {
      if ($a eq "#") { close $s; exit 0 }
      if ($a =~ /^@([0-9.]+)$/) { select(undef,undef,undef,$1); next }
      (my $b=$a) =~ s/\\r/\r/g; $b =~ s/\\n/\n/g; syswrite $s, $b;
    }
    my $sel=IO::Select->new($s); my $end=time+3;
    while (time < $end and $sel->can_read(0.5)) { my $n=sysread $s,my $buf,65536; last unless $n; print $buf }
  ' "$@"
}

LONG=$(head -c 1500 /dev/zero | tr '\0' 'a')
HUGE=$(head -c 3000 /dev/zero | tr '\0' 'b')
H='Host: t\r\n'
K2000=$(head -c 2000 /dev/zero | tr '\0' 'k')
K3000=$(head -c 3000 /dev/zero | tr '\0' 'm')
G="GET /index.html HTTP/1.1\r\n${H}X-T: next\r\nConnection: close\r\n\r\n"
client() {
  local c=$1 p=$2 b=$(($2+10))
  case $c in
    # bodies read (second server), then the next request on the same connection
    rbsmall)    send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 11\r\nX-T: rbs\r\n\r\nhello world" @0.3 "$G" ;;
    rbempty)    send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 0\r\nX-T: rbe\r\n\r\n" @0.3 "$G" ;;
    rbsplit)    send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 20\r\nX-T: rbsp\r\n\r\nabcde" @0.2 "fghij" @0.2 "klmno" @0.2 "pqrst" @0.3 "$G" ;;
    rbchunked)  send $b "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: rbc\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n" @0.3 "$G" ;;
    rbchunksplit) send $b "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: rbcs\r\n\r\n" @0.2 "a\r\n01234" @0.2 "56789\r\n3" @0.2 "\r\nabc\r\n0\r" @0.2 "\n\r\n" @0.3 "$G" ;;
    rblarge)    send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 6000\r\nX-T: rbl\r\n\r\n$K2000" @0.2 "$K2000" @0.2 "$K2000" @0.3 "$G" ;;
    rbchunklarge) send $b "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: rbcl\r\n\r\nbb8\r\n$K3000\r\n" @0.2 "7d0\r\n$K2000\r\n" @0.2 "0\r\n\r\n" @0.3 "$G" ;;
    rbpipe)     send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 5\r\nX-T: rbp\r\n\r\nhelloGET /sub/part.txt HTTP/1.1\r\n${H}X-T: rbp2\r\nConnection: close\r\n\r\n" ;;
    rbchunkpipe) send $b "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: rbcp\r\n\r\n" @0.3 "5\r\nhello\r\n0\r\n\r\nGET /sub/part.txt HTTP/1.1\r\n${H}X-T: rbcp2\r\nConnection: close\r\n\r\n" ;;
    rbexpect)   send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 5\r\nExpect: 100-continue\r\nX-T: rbx\r\n\r\n" @0.3 "hello" @0.3 "$G" ;;
    rb413)      send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 20000\r\nX-T: rb413\r\n\r\nabc" @0.3 "$G" ;;
    rbchunk413) send $b "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: rbc413\r\n\r\n4e20\r\nabc" @0.3 "$G" ;;
    rbbadchunk) send $b "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: rbbad\r\n\r\nzz\r\nhello\r\n" @0.3 "$G" ;;
    rbclose)    send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 3000\r\nX-T: rbcl\r\n\r\n$K2000" @0.2 "#" ;;
    rbchunkclose) send $b "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: rbcc\r\n\r\n10\r\nabc" @0.2 "#" ;;
    rbtimeout)  send $b "POST /index.html HTTP/1.1\r\n${H}Content-Length: 10\r\nX-T: rbto\r\n\r\nabc" @2.5 ;;
    # bodies discarded (first server), then the next request
    disc404)    send $p "POST /missing HTTP/1.1\r\n${H}Content-Length: 11\r\nX-T: d404\r\n\r\nhello" @0.2 " world" @0.3 "$G" ;;
    disclarge)  send $p "POST /bigdisc/missing HTTP/1.1\r\n${H}Content-Length: 9000\r\nX-T: dl\r\n\r\n$K3000" @0.2 "$K3000" @0.2 "$K3000" @0.3 "$G" ;;
    discchunk)  send $p "POST /discard/index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: dc\r\n\r\n5\r\nhel" @0.3 "lo\r\n0\r\n\r\n" @0.3 "$G" ;;
    discchunkpipe) send $p "POST /missing HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: dcp\r\n\r\n5\r\nhe" @0.3 "llo\r\n0\r\n\r\nGET /sub/part.txt HTTP/1.1\r\n${H}X-T: dcp2\r\nConnection: close\r\n\r\n" ;;
    disc413)    send $p "POST /index.html HTTP/1.1\r\n${H}Content-Length: 5000\r\nX-T: d413\r\n\r\n$K2000" @0.3 "$K3000" @0.3 "$G" ;;
    discexpect) send $p "POST /missing HTTP/1.1\r\n${H}Content-Length: 5\r\nExpect: 100-continue\r\nX-T: dx\r\n\r\n" @0.3 "hello" @0.3 "$G" ;;
    static)     send $p "GET /index.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    big)        send $p "GET /big.txt HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    http10)     send $p "GET /index.html HTTP/1.0\r\n\r\n" ;;
    keepalive)  send $p "GET /index.html HTTP/1.1\r\n${H}X-T: 1\r\n\r\n" @0.3 \
                        "GET /sub/part.txt HTTP/1.1\r\n${H}X-T: 2\r\n\r\n" @0.3 \
                        "GET /index.html HTTP/1.1\r\n${H}X-T: 3\r\nConnection: close\r\n\r\n" ;;
    idle)       send $p "GET /index.html HTTP/1.1\r\n${H}X-T: idle\r\n\r\n" @1.5 ;;
    pipelined)  send $p "GET /index.html HTTP/1.1\r\n${H}X-T: p1\r\n\r\nGET /nope HTTP/1.1\r\n${H}X-T: p2\r\n\r\nHEAD /sub/part.txt HTTP/1.1\r\n${H}X-T: p3\r\nConnection: close\r\n\r\n" ;;
    split)      send $p "GET /index" @0.2 ".html HT" @0.2 "TP/1.1\r\nHo" @0.2 "st: t\r\nConnection: close\r\n" @0.2 "\r\n" ;;
    body)       send $p "POST /index.html HTTP/1.1\r\n${H}Content-Length: 11\r\nX-T: body\r\n\r\nhello world" @0.3 \
                        "GET /index.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    chunked)    send $p "POST /index.html HTTP/1.1\r\n${H}Transfer-Encoding: chunked\r\nX-T: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" @0.3 \
                        "GET /index.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    toolarge)   send $p "POST /index.html HTTP/1.1\r\n${H}Content-Length: 5000\r\n\r\n" ;;
    notfound)   send $p "GET /missing HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    badline)    send $p "GARBAGE\r\n\r\n" ;;
    nohost)     send $p "GET / HTTP/1.1\r\n\r\n" ;;
    badte)      send $p "POST / HTTP/1.1\r\n${H}Transfer-Encoding: gzip\r\n\r\n" ;;
    duphost)    send $p "GET / HTTP/1.1\r\n${H}${H}\r\n" ;;
    longline)   send $p "GET /index.html?$LONG HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    longhdr)    send $p "GET /index.html HTTP/1.1\r\n${H}X-T: lh$LONG\r\nConnection: close\r\n\r\n" ;;
    pipelong)   send $p "GET /index.html HTTP/1.1\r\n${H}X-T: pl1\r\n\r\nGET /index.html HTTP/1.1\r\n${H}X-Long: $LONG\r\nX-T: pl2\r\nConnection: close\r\n\r\n" ;;
    hugehdr)    send $p "GET /index.html HTTP/1.1\r\n${H}X-Huge: $HUGE\r\n\r\n" ;;
    hugeline)   send $p "GET /$HUGE HTTP/1.1\r\n${H}\r\n" ;;
    ssi)        send $p "GET /ssi/page.shtml HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    authok)     send $p "GET /guarded/index.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    authbroken) send $p "GET /broken/index.html HTTP/1.1\r\n${H}Connection: close\r\n\r\n" ;;
    authkeep)   send $p "GET /guarded/index.html HTTP/1.1\r\n${H}X-T: ak1\r\n\r\n" @0.2 \
                        "GET /ssi/page.shtml HTTP/1.1\r\n${H}X-T: ak2\r\nConnection: close\r\n\r\n" ;;
    discardssi) send $p "POST /discard/index.html HTTP/1.1\r\n${H}Content-Length: 8\r\nX-T: ds\r\n\r\nabcd" @0.3 "efgh" @0.3 \
                        "GET /index.html HTTP/1.1\r\n${H}X-T: ds2\r\nConnection: close\r\n\r\n" ;;
    closediscard) send $p "POST /discard/index.html HTTP/1.1\r\n${H}Content-Length: 50\r\nX-T: dsc\r\n\r\nabcd" @0.3 "#" ;;
    closehdr)   send $p "GET /index.html HTTP/1.1\r\n${H}X-Par" @0.2 "#" ;;
    closebody)  send $p "POST /index.html HTTP/1.1\r\n${H}Content-Length: 50\r\nX-T: cb\r\n\r\nhalf" @0.2 "#" ;;
    closeline)  send $p "GET /ind" @0.2 "#" ;;
    closeidle)  send $p "GET /index.html HTTP/1.1\r\n${H}X-T: ci\r\n\r\n" @0.2 "#" ;;
    timeout)    send $p "GET /index.html HTTP/1.1\r\n${H}X-Slow: " @2.5 ;;
  esac
}
CASES="static big http10 keepalive idle pipelined split body chunked toolarge notfound badline nohost
 badte duphost longline longhdr pipelong hugehdr hugeline ssi authok authbroken authkeep closehdr
 closebody closeline closeidle timeout discardssi closediscard
 rbsmall rbempty rbsplit rbchunked rbchunksplit rblarge rbchunklarge rbpipe rbchunkpipe rbexpect rb413
 rbchunk413 rbbadchunk rbclose rbchunkclose rbtimeout disc404 disclarge discchunk discchunkpipe disc413
 discexpect"

port=18300
for v in $VARIANTS; do run $v $port; port=$((port+1)); done
sleep 0.5
for c in $CASES; do
  port=18300; pids=""
  for v in $VARIANTS; do client $c $port > "$OUT/$c.$v" & pids="$pids $!"; port=$((port+1)); done
  wait $pids
done
sleep 0.3
for v in $VARIANTS; do stop $v; done
sleep 0.5

# the date and the version differ between runs
norm() { LC_ALL=C sed -E 's/^Date: .*/Date: -/; s/nginx\/[0-9.]+/nginx/' "$1"; }
same=0; total=0
for c in $CASES; do
  total=$((total+1)); row="$c"; ok=1
  [ -s "$OUT/$c.plain" ] || case $c in close*|timeout|rbclose|rbchunkclose|rbtimeout) ;; *) ok=0; row="$row | plain empty" ;; esac
  for v in safe asan; do
    if cmp -s <(norm "$OUT/$c.plain") <(norm "$OUT/$c.$v"); then row="$row | $v ok"; else ok=0; row="$row | $v DIFF"; fi
  done
  [ $ok = 1 ] && same=$((same+1)); echo "$row"
done
for v in safe asan; do
  total=$((total+1))
  # a log that is missing or empty must not compare equal to another missing one
  if [ -s "$T/run/http-plain/logs/access.log" ] && [ -s "$T/run/http-$v/logs/access.log" ] &&
     cmp -s <(sort "$T/run/http-plain/logs/access.log") <(sort "$T/run/http-$v/logs/access.log"); then
    same=$((same+1)); echo "access.log $v | ok"; else echo "access.log $v | DIFF"; fi
done
echo "match $same/$total"
traps=$(grep -h "exited on signal\|Bounds\|AddressSanitizer\|alert\|emerg" \
  "$T"/run/http-{plain,safe,asan}/logs/error.log; cat "$T"/run/http-asan/logs/asan* 2>/dev/null)
[ -z "$traps" ] || { echo "$traps" | head; exit 1; }
[ $same = $total ]
