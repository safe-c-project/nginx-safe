#!/bin/bash
# mail.sh [variant]: run the mail auth_http cases through plain nginx and objs-<variant>/nginx (default safe)
# and compare, byte for byte, what the client sees, what the auth server is asked and what reaches the
# upstream. Ordinary protocol use only, all on 127.0.0.1. Prints one table row per case.
# Each variant runs one nginx: an http{} auth server serving fixed headers from empty files (no rewrite
# module here, so no `return`), and one mail server per case whose auth_http names that case's file.
set -uo pipefail
T=$(cd "$(dirname "$0")" && pwd); R=$(cd "$T/../.." && pwd)
B=${1:-safe}
# a missing build must fail the run, not compare an empty response with an empty response
for v in plain "$B"; do [ -x "$R/objs-$v/nginx" ] || { echo "no objs-$v/nginx" >&2; exit 1; }; done
OUT=$T/out/mail; rm -rf "$OUT"; mkdir -p "$OUT"
CASES="ok fail wait smtpcode down garbage escape"

# run <variant> <base port>: config, auth files, upstream, nginx
run() {
  local v=$1 p=$2 d=$T/run/mail-$1
  rm -rf "$d"; mkdir -p "$d/logs" "$d/auth"
  for c in ok fail wait smtpcode escape; do : > "$d/auth/$c"; done
  cat > "$d/nginx.conf" <<C
worker_processes 1;
error_log logs/error.log info;
pid logs/nginx.pid;
events { worker_connections 64; }
http {
  log_format auth '\$request|\$http_host|\$http_auth_method|\$http_auth_user|\$http_auth_pass|\$http_auth_protocol|\$http_auth_login_attempt|\$http_client_ip|\$http_auth_smtp_helo|\$http_auth_smtp_from|\$http_auth_smtp_to|\$http_x_extra';
  access_log logs/auth.log auth;
  server {
    listen 127.0.0.1:$p;
    root $d/auth;
    location = /ok { add_header Auth-Status OK; add_header Auth-Server 127.0.0.1; add_header Auth-Port $((p+9)); }
    location = /fail { add_header Auth-Status "Invalid login or password"; }
    location = /wait { add_header Auth-Status "Try later"; add_header Auth-Wait 1; }
    location = /smtpcode { add_header Auth-Status "Not you"; add_header Auth-Error-Code "550 5.7.1"; }
    location = /escape { add_header Auth-Status OK; add_header Auth-Server 127.0.0.1; add_header Auth-Port $((p+9)); add_header Auth-User "u%20 x:y"; add_header Auth-Pass "p w%"; }
  }
}
mail {
  auth_http_header X-Extra "extra value";
  server { listen 127.0.0.1:$((p+1)); protocol pop3; auth_http 127.0.0.1:$p/ok; }
  server { listen 127.0.0.1:$((p+2)); protocol pop3; auth_http 127.0.0.1:$p/fail; }
  server { listen 127.0.0.1:$((p+3)); protocol pop3; auth_http 127.0.0.1:$p/wait; }
  server { listen 127.0.0.1:$((p+4)); protocol smtp; smtp_auth login plain; auth_http 127.0.0.1:$p/smtpcode; }
  server { listen 127.0.0.1:$((p+5)); protocol pop3; auth_http 127.0.0.1:$((p+8))/down; }
  server { listen 127.0.0.1:$((p+6)); protocol pop3; auth_http 127.0.0.1:$((p+10))/garbage; }
  server { listen 127.0.0.1:$((p+7)); protocol pop3; auth_http 127.0.0.1:$p/escape; }
}
C
  # upstream: greets, logs each line it gets, answers +OK, closes after PASS
  perl -MIO::Socket::INET -e '$SIG{PIPE}="IGNORE"; $s=IO::Socket::INET->new(LocalAddr=>"127.0.0.1",LocalPort=>$ARGV[0],Listen=>5,ReuseAddr=>1) or die; open L,">>",$ARGV[1]; while($c=$s->accept){print $c "+OK up\r\n"; while(<$c>){print L $_; L->flush; print $c "+OK\r\n"; last if /^(QUIT|PASS)/i} close $c}' $((p+9)) "$d/logs/upstream.log" &
  echo $! > "$d/upstream.pid"; disown
  # garbage auth server: logs the request up to its blank line, answers a line that is not HTTP
  perl -MIO::Socket::INET -e '$SIG{PIPE}="IGNORE"; $s=IO::Socket::INET->new(LocalAddr=>"127.0.0.1",LocalPort=>$ARGV[0],Listen=>5,ReuseAddr=>1) or die; open L,">>",$ARGV[1]; while($c=$s->accept){while(<$c>){print L $_; last if /^\r?$/} L->flush; print $c "+OK not http\r\n\r\n"; close $c}' $((p+10)) "$d/logs/garbage.log" &
  echo $! >> "$d/upstream.pid"; disown
  ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=0} "$R/objs-$v/nginx" -p "$d" -c "$d/nginx.conf"
  sleep 0.5
}

stop() {
  local d=$T/run/mail-$1
  kill "$(cat "$d/logs/nginx.pid")" $(cat "$d/upstream.pid") 2>/dev/null; sleep 0.3
}

# client <case> <base port>: the client's side of each case
client() {
  local c=$1 p=$2 s=0.4
  case $c in
    ok)       (sleep $s; printf 'USER alice\r\n'; sleep $s; printf 'PASS secret\r\n'; sleep 1) | nc -w 2 127.0.0.1 $((p+1)) ;;
    fail)     (sleep $s; printf 'USER alice\r\n'; sleep $s; printf 'PASS wrong\r\n'; sleep 1) | nc -w 2 127.0.0.1 $((p+2)) ;;
    wait)     (sleep $s; printf 'USER bob\r\n'; sleep $s; printf 'PASS wrong\r\n'; sleep 1.6
               printf 'USER bob\r\n'; sleep $s; printf 'QUIT\r\n'; sleep $s) | nc -w 2 127.0.0.1 $((p+3)) ;;
    smtpcode) (sleep $s; printf 'EHLO client.example\r\n'; sleep $s
               printf 'AUTH PLAIN AGNhcm9sAHB3\r\n'; sleep 1; printf 'QUIT\r\n'; sleep $s) | nc -w 2 127.0.0.1 $((p+4)) ;;
    down)     (sleep $s; printf 'USER alice\r\n'; sleep $s; printf 'PASS secret\r\n'; sleep 1) | nc -w 2 127.0.0.1 $((p+5)) ;;
    garbage)  (sleep $s; printf 'USER alice\r\n'; sleep $s; printf 'PASS secret\r\n'; sleep 1) | nc -w 2 127.0.0.1 $((p+6)) ;;
    escape)   (sleep $s; printf 'USER us%%er\r\n'; sleep $s; printf 'PASS p%%w+x\r\n'; sleep 1) | nc -w 2 127.0.0.1 $((p+7)) ;;
  esac
}

run plain 18100; run "$B" 18200
for c in $CASES; do
  client $c 18100 > "$OUT/$c.plain" & a=$!; client $c 18200 > "$OUT/$c.$B" & b=$!
  wait $a $b   # not a bare wait: the upstreams are children too
done
stop plain; stop "$B"

# ports and the nginx version differ between the two runs; make them the same before comparing
norm() { sed -E 's/182([0-9][0-9])/181\1/g; s/127\.0\.0\.1:[0-9]+ *$//' "$1" | LC_ALL=C sed -E 's/nginx\/[0-9.]+//'; }
same=0; total=0
for c in $CASES; do
  total=$((total+1))
  if cmp -s <(norm "$OUT/$c.plain") <(norm "$OUT/$c.$B"); then same=$((same+1)); echo "$c | client ok"; else echo "$c | client DIFF"; fi
done
for f in auth.log upstream.log garbage.log; do
  total=$((total+1))
  if cmp -s <(norm "$T/run/mail-plain/logs/$f") <(norm "$T/run/mail-$B/logs/$f"); then same=$((same+1)); echo "$f | ok"; else echo "$f | DIFF"; fi
done
echo "match $same/$total"
# the exit status says whether the builds matched with no trap (it was head's, always 0)
traps=$(grep -h "exited on signal\|Bounds\|AddressSanitizer\|alert\|emerg" \
  "$T/run/mail-plain/logs/error.log" "$T/run/mail-$B/logs/error.log")
[ -z "$traps" ] || { echo "$traps" | head; exit 1; }
[ $same = $total ]
