#!/usr/bin/env bash
# guards/tests/secret-scan-lib.test.sh — the shared local scan (hooks/secret-scan-lib.sh)
# that combined-hook, mcp-output-guard, publish-guard, outbound-guard and
# userpromptsubmit-guard call.
#
# Proves: a secret is redacted and its rule IDs are reported; clean text is left
# alone; the scanner runs with the session's environment passes on and gitleaks
# NOT skipped; a missing or crashing scanner returns 1 (so the caller can fail its
# own way); a scanner that outlives its budget returns 1 with SS_TIMED_OUT=1. All
# values are fabricated at run time. Needs: bash, python3 (for a clock only).

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=guards/tests/utf8-locale.sh
. "$HERE/utf8-locale.sh"
HOOKS="${GUARDS_TEST_HOOKS_DIR:-$HERE/../hooks}"
REAL_SCAN="$HOOKS/../vendor/secret-guard-core/scan.sh"

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export HOME="$T/home"; mkdir -p "$HOME"

pass=0 fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }

# Wrapper that records how the scanner was invoked, then delegates.
cat > "$T/scan-wrapper.sh" <<WRAP
#!/usr/bin/env bash
echo "skip_gitleaks=\${SECRET_GUARD_SKIP_GITLEAKS:-0} env_values=\${SECRET_GUARD_ENV_VALUES:-0}" >> "$T/invocations.log"
exec bash "$REAL_SCAN"
WRAP
chmod +x "$T/scan-wrapper.sh"

VAL="Tq7vN2xLm9Kd4RzP8wYb"

# scan_in_subshell SCANNER TEXT [ENV...] -> prints "rc changed rules timed_out", leaves the redacted text in $T/final
scan() {
  local scanner="$1" text="$2"; shift 2
  printf '%s' "$text" > "$T/in.txt"
  (
    export SECRET_SCAN="$scanner" SS_WORK="$T/work"
    # shellcheck disable=SC2163  # each argument is a NAME=value pair
    for kv in "$@"; do export "$kv"; done
    mkdir -p "$SS_WORK"
    # shellcheck source=guards/hooks/secret-scan-lib.sh
    . "$HOOKS/secret-scan-lib.sh"
    secret_scan "$T/in.txt"; rc=$?
    [ -f "$SS_OUT" ] && cp "$SS_OUT" "$T/final" || : > "$T/final"
    echo "$rc $SS_CHANGED ${SS_RULES:-none} ${SS_TIMED_OUT:-0}"
  )
}

# 1. a secret is redacted, rules reported, text changed
: > "$T/invocations.log"
r="$(scan "$T/scan-wrapper.sh" "x DB_PASSWORD=$VAL y")"
set -- $r
[ "$1" = 0 ] && [ "$2" = 1 ] && [ "$3" != none ] && ok || bad "a finding: rc=0, changed, rules reported ($r)"
! grep -q "$VAL" "$T/final" && grep -q REDACTED "$T/final" && ok || bad "the value is gone from the output"
# 2. the scanner ran with the environment passes on and gitleaks not skipped
grep -q 'skip_gitleaks=0 env_values=1' "$T/invocations.log" && ok || bad "scanner ran with ENV_VALUES=1 and gitleaks not skipped ($(cat "$T/invocations.log"))"
# 3. clean text is untouched
r="$(scan "$T/scan-wrapper.sh" "nothing sensitive here")"
set -- $r
[ "$1" = 0 ] && [ "$2" = 0 ] && [ "$3" = none ] && ok || bad "clean text: rc=0, unchanged, no rules ($r)"
# 4. a value from the session's own environment is redacted (a bare copy of a secret-named variable)
r="$(scan "$T/scan-wrapper.sh" "value is $VAL end" "SERVICE_API_TOKEN=$VAL")"
set -- $r
[ "$1" = 0 ] && [ "$2" = 1 ] && ! grep -q "$VAL" "$T/final" && ok || bad "an environment value is redacted ($r)"
# 5. no scanner file: return 1, not timed out
r="$(scan "$T/does-not-exist.sh" "x")"
[ "$r" = "1 0 none 0" ] && ok || bad "missing scanner: rc=1, not a timeout ($r)"
# 6. a crashing scanner: return 1, not timed out
printf '#!/usr/bin/env bash\nexit 3\n' > "$T/crash.sh"
r="$(scan "$T/crash.sh" "x")"
[ "$r" = "1 0 none 0" ] && ok || bad "crashing scanner: rc=1, not a timeout ($r)"
# 7. a scanner that outlives its budget: return 1 with SS_TIMED_OUT=1, quickly
if command -v timeout >/dev/null 2>&1; then
  printf '#!/usr/bin/env bash\nsleep 30\n' > "$T/hang.sh"
  s0="$(date +%s)"
  r="$(scan "$T/hang.sh" "x" SS_LOCAL_TIMEOUT=1)"
  took=$(( $(date +%s) - s0 ))
  [ "$r" = "1 0 none 1" ] && [ "$took" -le 6 ] && ok || bad "hung scanner: rc=1 and timed out within the budget ($r, ${took}s)"
else
  ok
fi

# The scan runs under the session's locale, not LC_ALL=C: under C, a quoted value after a multibyte delimiter
# (U+3000 after the = sign) comes back unredacted (a 1,152-case comparison found 96 such shapes). A made-up value.
# The locale is found at run time (macOS has no C.UTF-8; asking for it silently falls back to C and would reproduce
# the leak this check guards against) and proven multibyte. No UTF-8 locale on CI is a failure, not a skip.
require_utf8_locale; have_utf8=$?
if [ "$have_utf8" = 1 ]; then
  bad "a working UTF-8 locale is available on CI"
elif [ "$have_utf8" = 0 ]; then
  U3="Zq4Lm8RtWx2KdN7vPb9Y"
  printf 'line before\nSERVICE_API_TOKEN=\xe3\x80\x80"%s" trailing text\nafter\n' "$U3" > "$T/u3000.txt"
  out_u3="$(LC_ALL="$UTF8_LOCALE" SS_WORK="$T/work-u3" SECRET_SCAN="$REAL_SCAN" bash -c '. "$1/secret-scan-lib.sh"; mkdir -p "$SS_WORK"; secret_scan "$2" >/dev/null; cat "$SS_OUT"' _ "$HOOKS" "$T/u3000.txt" 2>/dev/null)"
  case "$out_u3" in *"$U3"*) bad "a quoted value after a U+3000 delimiter is left in the output (locale $UTF8_LOCALE)" ;; *) ok ;; esac
  case "$out_u3" in *"line before"*"after"*) ok ;; *) bad "the surrounding text of the U+3000 case is kept" ;; esac
fi

echo "secret-scan-lib: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
