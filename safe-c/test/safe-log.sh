#!/bin/bash
# ngx_safe_log's formatter against ngx_snprintf, byte for byte, plus the mismatches it
# must refuse. Links safe_log_test.c with objs-safe's objects (build.sh safe first).
set -euo pipefail
cd "$(dirname "$0")/../.."
export SDKROOT=${SDKROOT:-$(xcrun --show-sdk-path)}
O=objs-safe; X=$O/safe_log_test
INC="-I src/core -I src/event -I src/event/modules -I src/event/quic -I src/os/unix -I $O"
/usr/bin/clang -c -O -w $INC -o $O/safe_log_test.o safe-c/test/safe_log_test.c
# nginx.o has main; the test's own entry point is used instead
OBJS=$(awk '/^objs-safe\/nginx:/{f=1} f&&/LINK/{p=1} p{e=!/\\$/; if (/\.o/) {gsub(/[\t\\ ]/,""); print}; if (e) exit}' $O/Makefile)
LIBS=$(awk '/^objs-safe\/nginx:/{f=1} f&&/LINK/{p=1} p{e=!/\\$/; if (/^\t-/) {gsub(/\\/,""); print}; if (e) exit}' $O/Makefile)
/usr/bin/clang -o $X -Wl,-e,_safe_log_test_main $OBJS $O/safe_log_test.o $LIBS
$X
