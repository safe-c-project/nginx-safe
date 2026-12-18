#!/bin/bash
# run.sh: put each nginx 2026 CVE back into the Safe C port (<id>.patch takes the upstream fix out again) and
# check that Safe C does with it what expect.txt says. Works in a scratch git worktree of HEAD plus the checkout's
# uncommitted changes (made under TMPDIR, removed after); the checkout is not touched. Prints one row per CVE.
# Exits 1 on a mismatch, a patch that no longer applies, or a CVE missed here that the reference catches.
set -uo pipefail
C=$(cd "$(dirname "$0")" && pwd); R=$(cd "$C/../.." && pwd)
[ -x "$R/objs-safe/nginx" ] || { echo "no objs-safe: run safe-c/build.sh safe first" >&2; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/ngx-cve.XXXXXX") && rmdir "$W" || exit 1
git -C "$R" worktree add -q --detach "$W" HEAD || exit 1
trap 'git -C "$R" worktree remove --force "$W"' EXIT
# check.sh reads ngx_auto_config.h from objs-safe
ln -s "$R/objs-safe" "$W/objs-safe"
if [ -n "$(git -C "$R" diff HEAD)" ]; then
  git -C "$R" diff HEAD --binary | git -C "$W" apply || { echo "cannot copy the uncommitted changes" >&2; exit 1; }
  # committed on the scratch worktree's detached HEAD, so git diff below shows only what a CVE patch changed
  git -C "$W" -c user.name=run.sh -c user.email=run.sh@localhost commit -qa --no-verify -m "uncommitted changes" ||
    exit 1
fi
cd "$W" || exit 1

# A patch that only takes a fix out can leave a helper unused; that warning is not Safe C finding the bug.
CHECK_ARGS="-Wno-unused-function"

# fn_at FILE LINE: the function (nginx style, name at column 0) that LINE is in, or -
fn_at() {
  awk -v n="$2" 'NR > n { exit } /^[a-z_][a-zA-Z0-9_]*\(/ { f = $0; sub(/\(.*/, "", f); in_fn = 1 }
    /^}/ && NR < n { in_fn = 0 } END { print (in_fn ? f : "-") }' "$1"
}
# fn_body FILE FUNC: its return type line, its name line and its body
fn_body() {
  awk -v f="$2" '{ prev = cur; cur = $0 } $0 ~ "^" f "\\(" { print prev; p = 1 } p { print } p && /^}/ { exit }' "$1"
}
# fn_lines FILE FUNC TEXT: the line numbers in FUNC that have TEXT
fn_lines() {
  awk -v f="$2" -v t="$3" '$0 ~ "^" f "\\(" { p = 1 } p && index($0, t) { print NR } p && /^}/ { exit }' "$1"
}
# checked FILE FUNC: FUNC exists and nothing in it is __unsafe (the function, a block, a forge or a cast)
checked() {
  local b; b=$(fn_body "$1" "$2"); [ -n "$b" ] && ! grep -q "__unsafe\|_Unchecked" <<< "$b"
}
# changed FILE: the line numbers the applied patch changed (a deletion counts as the line after it)
changed() {
  git diff -U0 -- "$1" | sed -nE 's/^@@ -[0-9,]+ \+([0-9]+)(,([0-9]+))? @@.*/\1 \3/p' |
    while read -r s n; do n=${n:-1}; [ "$n" = 0 ] && n=1; seq "$s" $((s + n - 1)); done
}
# ir_checks LL FUNC: "line message" for every run-time check in FUNC's IR
ir_checks() {
  perl -e 'my ($ll, $fn) = @ARGV; my (%chk, %str, %used, $in); open my $F, "<", $ll or die;
    while (<$F>) {
      $chk{$1} = [$2, $3] if /^(\@safec\.check[.0-9]*) = .*\{ ptr \@[.a-z0-9]+, ptr (\@[.a-z0-9]+), i32 (\d+), i32 \d+ \}/;
      $str{$1} = $2 if /^(\@\.str[.0-9]*) = .*c"(.*)\\00"/;
      if (/^define .*\@\Q$fn\E\(/) { $in = 1 } elsif ($in && /^}/) { $in = 0 }
      if ($in) { $used{$1} = 1 while /(\@safec\.check[.0-9]*)\b/g }
    }
    print "$chk{$_}[1] $str{$chk{$_}[0]}\n" for grep { $chk{$_} } keys %used' "$1" "$2"
}

rows=""; fail=0
row() { rows="$rows$1 | $2 | $3 | $4 | $5"$'\n'; }
while read -r id ref want rest; do
  case $id in ''|'#'*) continue ;; esac
  p=$C/$id.patch
  if [ "$want" = not-ported ]; then
    [ -f "$p" ] && { row "$id" "$ref" "$want" "a patch for a file not ported" FAIL; fail=1; continue; }
    row "$id" "$ref" "not ported" "$rest" -; continue
  fi
  if ! git apply --check "$p" 2> /dev/null; then
    row "$id" "$ref" "$want" "patch does not apply" FAIL; fail=1; continue
  fi
  git apply "$p"
  files=$(git diff --name-only)
  out=$(SAFE_C_FILES="$files" bash safe-c/check.sh $CHECK_ARGS 2>&1); rc=$?
  # where the patch is: function names, * when the function is not checked code
  where=""; patched_checked=1
  for f in $files; do
    for fn in $(for l in $(changed "$f"); do fn_at "$f" "$l"; done | sort -u); do
      # - is a line outside any function (an enum, a declaration): no code runs there
      if [ "$fn" = - ]; then continue; elif checked "$f" "$fn"; then where="$where $fn"; else where="$where $fn*"; patched_checked=0; fi
    done
  done
  got=""; why=""
  case $want in
    rejected)
      if [ $rc != 0 ] && grep -qF -- "$rest" <<< "$out"; then got=rejected
      elif [ $rc != 0 ]; then why="rejected, but not with '$rest': $(grep -m1 error: <<< "$out")"
      else why="builds"; fi ;;
    missed)
      if [ $rc = 0 ]; then got=missed; else why="now rejected: $(grep -m1 error: <<< "$out")"; fi ;;
    bounded)
      set -- $rest; fn=$1; access=$2; f=$(grep -l "^$fn(" $files | head -1)
      if [ $rc != 0 ]; then why="does not build: $(grep -m1 error: <<< "$out")"
      elif [ -z "$f" ]; then why="$fn is not in the patched files"
      elif [ $patched_checked = 0 ] || ! checked "$f" "$fn"; then why="the patch or $fn is __unsafe code"
      elif [ "$ref" != stopped ]; then why="the reference does not stop it at run time"
      else
        ll=$W/ir.ll
        SAFE_C_ACTION="-S -emit-llvm -o $ll" SAFE_C_FILES=$f bash safe-c/check.sh $CHECK_ARGS -O0 -gline-tables-only \
          > /dev/null 2>&1
        lines=$(fn_lines "$f" "$fn" "$access" | tr '\n' ' ')
        hit=$(ir_checks "$ll" "$fn" | awk -v ls=" $lines" 'index(ls, " " $1 " ") && /indexing above upper bound/' | head -1)
        rm -f "$ll"
        if [ -n "$lines" ] && [ -n "$hit" ]; then got=bounded; where="$where; ${hit%% *}: ${hit#* }"
        else why="no upper bound check at '$access' (lines: ${lines:-none})"; fi
      fi ;;
    zeroed)
      fn=${rest%% *}; f=$(grep -l "^$fn(" $files | head -1)
      allocs=$(grep -ho "[a-z_0-9]*(ngx_pool_t[^;]*__attribute__((malloc" safe-c/types/*.h | sed 's/(.*//' | sort -u)
      zeroed=$(grep -h "_Zeroed [a-z_0-9]*(ngx_pool_t" safe-c/types/*.h | sed -E 's/.*_Zeroed ([a-z_0-9]*)\(.*/\1/' | sort -u)
      body=$([ -n "$f" ] && fn_body "$f" "$fn")
      used=$(for a in $allocs; do grep -q "\b$a(" <<< "$body" && echo "$a"; done)
      bad=$(for a in $used; do grep -qx "$a" <<< "$zeroed" || echo "$a"; done)
      if [ $rc != 0 ]; then why="does not build: $(grep -m1 error: <<< "$out")"
      elif [ -z "$f" ] || [ $patched_checked = 0 ] || ! checked "$f" "$fn"; then why="$fn is missing or __unsafe code"
      elif [ -z "$used" ]; then why="$fn allocates with none of: $(echo $allocs)"
      elif [ -n "$bad" ]; then why="$fn allocates with $(echo $bad), which does not zero"
      else got=zeroed; where="$where; allocates with $(echo $used)"; fi ;;
    *) why="unknown result '$want'" ;;
  esac
  git apply -R "$p"
  if [ "$got" = "$want" ]; then
    if [ "$want" = missed ] && [ "$ref" != missed ]; then
      row "$id" "$ref" missed "${where# }: $rest" "FAIL (the reference catches it)"; fail=1
    else
      row "$id" "$ref" "$got" "${where# }" ok
    fi
  else
    row "$id" "$ref" "$want" "$why" FAIL; fail=1
  fi
done < "$C/expect.txt"

echo "CVE | reference | here | where (* = __unsafe) | status"
printf "%s" "$rows"
n=$(grep -c "^CVE-" "$C/expect.txt")
[ "$n" = 10 ] || { echo "expect.txt has $n CVEs, not 10"; fail=1; }
exit $fail
