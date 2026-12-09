#!/usr/bin/env bash
# guards/tests/combined-hook.test.sh — the Bash output hook (combined-hook.sh).
#
# This hook runs on EVERY Bash call, so these tests pin the things that must
# not regress: a secret in stdout or stderr is redacted by the local scanner, clean
# output is not rewritten at all, output past the scan cap is disclosed, the
# result keeps the tool's own interrupted/isImage flags, a scanner that cannot
# run lets the output through (open) with a line on stderr, and a non-Bash tool
# is ignored. There is no service and no PII or injection note; no-service.test.sh
# pins that the hook opens no connection. All values are fabricated at run time.
# Needs: bash, jq, python3.

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=guards/tests/utf8-locale.sh
. "$HERE/utf8-locale.sh"
HOOK="${GUARDS_TEST_HOOKS_DIR:-$HERE/../hooks}/combined-hook.sh"
T="$(mktemp -d)"
export HOME="$T/home"; mkdir -p "$HOME"
unset GUARDS_DISABLE

# Timing budgets are multiplied by GUARDS_TEST_BUDGET_FACTOR (default 1). Only the shared macOS CI runner
# sets it (2): the same checks pass at 1 on a real Mac, and correctness is asserted regardless.
BF="${GUARDS_TEST_BUDGET_FACTOR:-1}"

# A hang must fail in about two minutes, not when the CI job times out: a watchdog ends this script. The watchdog
# polls once a second and leaves quietly when the suite is done (a flag file) or its parent is gone; killing its
# `sleep` instead made it carry on and print a false "hung" failure on every normal run.
PARENT=$$; DONE_FLAG="${TMPDIR:-/tmp}/combined-hook-test-done.$$"; rm -f "$DONE_FLAG"
(
  n=0
  while [ "$n" -lt "${GUARDS_TEST_TIMEOUT:-120}" ]; do
    sleep 1
    [ -e "$DONE_FLAG" ] && exit 0
    kill -0 "$PARENT" 2>/dev/null || exit 0
    n=$((n + 1))
  done
  echo "FAIL: combined-hook suite did not finish in ${GUARDS_TEST_TIMEOUT:-120} s (hung)"
  kill -TERM "$PARENT" 2>/dev/null
) >&2 &
WATCHDOG=$!; disown "$WATCHDOG" 2>/dev/null || true
trap ': > "$DONE_FLAG"; kill "$WATCHDOG" 2>/dev/null; rm -rf "$T" "$DONE_FLAG"' EXIT

pass=0 fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }

VAL="Tq7vN2xLm9Kd4RzP8wYb"        # fabricated here, never a real credential
SEC="DB_PASSWORD=$VAL"

now_ms() { # BSD date has no %N (it prints a literal N); python3 is already required
  local n; n="$(date +%s%N 2>/dev/null)"
  case "$n" in *N|"") python3 -c 'import time; print(int(time.time() * 1000))' ;; *) echo $((n / 1000000)) ;; esac
}
hook() { # hook STDOUT STDERR [ENV...] -> raw hook stdout; writes elapsed ms to $T/ms
  local s e out
  printf '%s' "$1" > "$T/h.out"; printf '%s' "$2" > "$T/h.err"
  s=$(now_ms)
  out="$(jq -n --rawfile o "$T/h.out" --rawfile e "$T/h.err" '{tool_name:"Bash",tool_input:{command:"x"},tool_response:{stdout:$o,stderr:$e,interrupted:false,isImage:false}}' \
    | env "${@:3}" bash "$HOOK" 2>"$T/h.stderr")"
  e=$(now_ms); echo $((e - s)) > "$T/ms"
  printf '%s' "$out"
}
field() { printf '%s' "$1" | jq -r ".hookSpecificOutput.updatedToolOutput.$2 // empty" 2>/dev/null; }

# 1. clean output: no rewrite at all
out="$(hook "all good here" "")"; [ -z "$out" ] && ok || bad "clean output produces no rewrite"

# 2. a secret in stdout is redacted
out="$(hook "x $SEC y" "")"
so="$(field "$out" stdout)"
[[ -n "$so" && "$so" != *"$VAL"* && "$so" == *REDACTED* ]] && ok || bad "stdout secret redacted ($so)"

# 3. stderr is scanned too, and stdout next to it is kept
out="$(hook "fine" "err $SEC")"
[[ "$(field "$out" stderr)" != *"$VAL"* && -n "$(field "$out" stderr)" && "$(field "$out" stdout)" == fine ]] && ok || bad "stderr redacted, stdout kept"

# 3b. both streams at once
out="$(hook "a $SEC" "b $SEC")"
[[ "$(field "$out" stdout)" != *"$VAL"* && "$(field "$out" stderr)" != *"$VAL"* && -n "$(field "$out" stdout)" && -n "$(field "$out" stderr)" ]] && ok || bad "both streams redacted"

# 3c. the tool's own flags survive the rewrite
out="$(jq -nc --arg o "x $SEC" '{tool_name:"Bash",tool_input:{command:"x"},tool_response:{stdout:$o,stderr:"",interrupted:true,isImage:false}}' | bash "$HOOK" 2>/dev/null)"
[ "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.updatedToolOutput.interrupted')" = true ] && ok || bad "interrupted flag kept"

# 3d. the answer has exactly the documented shape (no leftover note fields)
out="$(hook "x $SEC y" "")"
[ "$(printf '%s' "$out" | jq -c 'keys, (.hookSpecificOutput | keys)')" = '["hookSpecificOutput"]
["hookEventName","updatedToolOutput"]' ] && ok || bad "answer shape: $(printf '%s' "$out" | jq -c 'keys, (.hookSpecificOutput | keys)' | tr '\n' ' ')"

# 4. a value from the session's own environment is redacted when it appears bare
out="$(hook "the value is $VAL ok" "" "SERVICE_API_TOKEN=$VAL")"
so="$(field "$out" stdout)"
[[ -n "$so" && "$so" != *"$VAL"* ]] && ok || bad "an environment value is redacted ($so)"

# 5. big output (190 KB), secret at the end: redacted, and the hook stays fast
big="$(python3 -I -c "print('log line number one two three four five six seven\n' * 4000)")"
out="$(hook "${big}$SEC" "")"
[[ -n "$out" && "$(field "$out" stdout)" != *"$VAL"* ]] && ok || bad "secret at the end of 190 KB is redacted (output empty: ${#out} bytes)"
MS="$(cat "$T/ms")"
# A fixed budget on a shared runner flakes. Take the best of up to three measurements: a real slowdown makes all of
# them slow, runner noise does not.
for _ in 1 2; do
  [ "$MS" -le $((3000 * BF)) ] && break
  hook "${big}$SEC" "" > /dev/null; again="$(cat "$T/ms")"
  [ "$again" -lt "$MS" ] && MS="$again"
done
# Say where the time goes, so a slow runner can be read from the log.
echo "timing: bash ${BASH_VERSION%%[( ]*} (hook shell: $(bash -c 'echo ${BASH_VERSION%%[( ]*}')) LANG=${LANG:-} LC_ALL=${LC_ALL:-}; 190 KB hook, best of up to three: ${MS} ms (budget $((3000 * BF)) ms)"
[ "$MS" -le $((3000 * BF)) ] && ok || bad "190 KB output took ${MS} ms (budget $((3000 * BF)), best of three)"

# 5b. a secret next to multibyte text is still redacted and the text comes back intact, under a real UTF-8 locale
# (found at run time: macOS has no C.UTF-8) and under C
require_utf8_locale; have_utf8=$?
[ "$have_utf8" = 1 ] && bad "a working UTF-8 locale is available on CI"
locs=(C)
[ "$have_utf8" = 0 ] && locs=("$UTF8_LOCALE" C)
for loc in "${locs[@]}"; do
  out="$(hook "日本語のログ ünïcödé 🔑 DB_PASSWORD=$VAL 終わり" "" "LANG=$loc" "LC_ALL=$loc")"
  so="$(field "$out" stdout)"
  [[ -n "$so" && "$so" != *"$VAL"* && "$so" == *"日本語のログ ünïcödé 🔑 DB_PASSWORD="*"終わり" ]] && ok || bad "secret next to multibyte text redacted, text intact (locale $loc): ${so:0:90}"
done
MBV="ÅÄÖ你好世界"   # a fabricated multibyte value
out="$(hook "$(printf '日本語%.0s' 1 2 3 4 5 6 7 8 9 10) pass""word=$MBV" "")"
[[ "$(field "$out" stdout)" != *"你好世界"* ]] && ok || bad "a multibyte secret value is redacted"

# 6. past the scan cap: what is inside is scanned, the rest is passed through with a disclosure
out="$(hook "first $SEC $(python3 -I -c "print('z' * 600)") later $SEC" "" SECRET_MAX_BYTES=200)"
so="$(field "$out" stdout)"
[[ "$so" == "⚠️  Only the first 200 bytes of this output were scanned for secrets"* ]] && ok || bad "past the cap: a disclosure leads the output (${so:0:80})"
[[ "$so" != *"first $VAL"* && "$so" == *"later $SEC"* ]] && ok || bad "past the cap: the head is redacted, the unscanned tail is kept as is"

# 7. no scanner on disk: the output passes through unchanged (open), with a line on stderr
cp -r "$HERE/../hooks" "$T/hooks-noscan"
out="$(jq -nc --arg o "x $SEC y" '{tool_name:"Bash",tool_input:{command:"x"},tool_response:{stdout:$o,stderr:"",interrupted:false,isImage:false}}' | bash "$T/hooks-noscan/combined-hook.sh" 2>"$T/e7")"
[ -z "$out" ] && grep -q 'could not run' "$T/e7" && ok || bad "no scanner: passes through with a stderr line (out=${#out} bytes, $(cat "$T/e7"))"

# 8. non-Bash tools are ignored
out="$(jq -n --arg o "x $SEC" '{tool_name:"Read",tool_response:{stdout:$o}}' | bash "$HOOK")"; [ -z "$out" ] && ok || bad "non-Bash tool ignored"

# 9. empty stdout and stderr: nothing to do
out="$(hook "" "")"; [ -z "$out" ] && ok || bad "empty output produces no rewrite"

echo "combined-hook: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
