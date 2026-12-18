#!/bin/bash
# Fetch every test MP4 with several start/end ranges through plain nginx (:18080) and
# Safe C nginx (:18081) and compare the bytes. Prints one table row per file.
set -uo pipefail
T=$(cd "$(dirname "$0")" && pwd); OUT=$T/out; mkdir -p "$OUT"
# a missing build must fail the run
for v in plain safe; do [ -x "$T/../../objs-$v/nginx" ] || { echo "no objs-$v/nginx" >&2; exit 1; }; done
# this run's logs only, so a trap from an earlier run does not count
rm -f "$T/run/plain/logs/error.log" "$T/run/safe/logs/error.log"
"$T/serve.sh" plain 18080; "$T/serve.sh" safe 18081
RANGES=("" "start=0" "start=1.5" "start=5" "end=3" "start=2&end=7.25" "start=10&end=11" "start=19.9" "start=100" "end=0.5" "start=3.333&end=3.334")
total=0; same=0
for f in "$T"/www/*.mp4; do
  b=$(basename "$f"); row="$b"
  for q in "${RANGES[@]}"; do
    a=$(curl -s -o "$OUT/p" -w "%{http_code}" "http://127.0.0.1:18080/$b?$q")
    c=$(curl -s -o "$OUT/s" -w "%{http_code}" "http://127.0.0.1:18081/$b?$q")
    total=$((total+1))
    # 000 is no response: a server that is down matches the other only by accident
    if [ "$a" != 000 ] && [ "$a" = "$c" ] && cmp -s "$OUT/p" "$OUT/s"; then same=$((same+1)); row="$row | $a ok"; else row="$row | $a/$c DIFF"; fi
  done
  echo "$row"
done
echo "match $same/$total"
"$T/serve.sh" plain 18080 stop; "$T/serve.sh" safe 18081 stop
# the exit status says whether every range matched with no trap (it was head's, always 0)
traps=$(grep -h "exited on signal\|Bounds" "$T/run/plain/logs/error.log" "$T/run/safe/logs/error.log")
[ -z "$traps" ] || { echo "$traps" | head; exit 1; }
[ $same = $total ]
