#!/usr/bin/env bash
# guards/tests/guards-selfheal.test.sh — the SessionStart self-heal script
# (bin/guards-selfheal.sh).
#
# The script no longer manages a container or a service. Pins: it always exits 0;
# it never calls docker, never calls a service endpoint (GUARDS_ENDPOINT is ignored)
# and never writes the files the container half used to create; with gitleaks on
# PATH it downloads nothing; without gitleaks and without a network it warns and
# carries on; it warns when jq is missing; it says, once, when the installed plugin
# is behind upstream; and it stays silent otherwise. The patched-gitleaks download
# and its hash check have their own suite (gitleaks-install.test.sh). Stubs for
# `docker`, `curl`, `git` and `gitleaks` are put first on PATH, so no network is
# involved. All values are fabricated. Needs: bash, jq.
#
# SCRIPT_SRC=/path/to/other/guards-selfheal.sh runs the same cases against a
# different copy of the script (negative controls).

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_SRC="${SCRIPT_SRC:-$HERE/../bin/guards-selfheal.sh}"
BASH_BIN="$(command -v bash)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

mkdir -p "$T/p/guards/bin" "$T/p/guards/hooks" "$T/p/guards/docker" "$T/p/guards/vendor/secret-guard-core" "$T/shim" "$T/nogit" "$T/sys" "$T/home"
cp "$SCRIPT_SRC" "$T/p/guards/bin/guards-selfheal.sh"
cp "$HERE/../bin/guards-switch.sh" "$T/p/guards/bin/" 2>/dev/null
cp "$HERE/../hooks/disable-lib.sh" "$T/p/guards/hooks/" 2>/dev/null
cp "$HERE/../vendor/secret-guard-core/gitleaks-assets.sha256" "$T/p/guards/vendor/secret-guard-core/"
echo "services: {}" > "$T/p/guards/docker/docker-compose.yml"   # only matters to the control: the old script looked for it
SCRIPT="$T/p/guards/bin/guards-selfheal.sh"

# The system PATH minus everything the cases need to control.
for d in /usr/local/bin /usr/bin /bin; do
  for f in "$d"/*; do
    n="$(basename "$f")"
    # no `timeout` either: macOS has none, and the script has to work without it
    case "$n" in docker|gitleaks|curl|git|jq|systemctl|timeout) continue ;; esac
    [ -e "$T/sys/$n" ] || ln -s "$f" "$T/sys/$n" 2>/dev/null
  done
done

mk() { printf '%s\n' "$2" > "$1"; chmod +x "$1"; }
mk "$T/shim/gitleaks" '#!/usr/bin/env bash
exit 0'
mk "$T/shim/git" '#!/usr/bin/env bash
[ -f "$GH_STATE/remote_head" ] && printf "%s\trefs/heads/main\n" "$(cat "$GH_STATE/remote_head")"
exit 0'
mk "$T/shim/curl" '#!/usr/bin/env bash
url=""; for a in "$@"; do case "$a" in http*) url="$a" ;; esac; done
echo "curl $url" >> "$GH_STATE/curl.log"
exit 7'
mk "$T/shim/docker" '#!/usr/bin/env bash
echo "$*" >> "$GH_STATE/docker.log"
exit 0'
JQ_REAL="$(command -v jq)"
ln -s "$JQ_REAL" "$T/shim/jq"

pass=0 fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }

new_state() { S="$T/state.$RANDOM"; mkdir -p "$S"; : > "$S/docker.log"; : > "$S/curl.log"; }
# run_heal [ENV...] -> $S/out, $S/err, $S/rc ; EXTRA_PATH is put in front, REMOVE_SHIM names shims left out
run_heal() {
  local path="$T/shim:$T/sys"
  [ -n "${NO_GITLEAKS:-}" ] && { mkdir -p "$T/shim2"; for f in "$T/shim"/*; do [ "$(basename "$f")" = gitleaks ] || ln -sf "$f" "$T/shim2/$(basename "$f")"; done; path="$T/shim2:$T/sys"; }
  [ -n "${NO_JQ:-}" ] && { mkdir -p "$T/shim3"; for f in "$T/shim"/*; do case "$(basename "$f")" in jq) ;; *) ln -sf "$f" "$T/shim3/$(basename "$f")" ;; esac; done; path="$T/shim3:$T/sys"; }
  env "PATH=$path" "HOME=$T/home" "GH_STATE=$S" "$@" "$BASH_BIN" "$SCRIPT" >"$S/out" 2>"$S/err"
  echo $? > "$S/rc"
}
rcof() { cat "$S/rc"; }

# 1. up to date, gitleaks present: exit 0, silent on stdout, nothing downloaded, docker never called
new_state; rm -rf "${T:?}/home"; mkdir -p "$T/home"
run_heal
[ "$(rcof)" = 0 ] && ok || bad "exit code is 0 (got $(rcof))"
[ ! -s "$S/out" ] && ok || bad "up to date: nothing on stdout ($(cat "$S/out"))"
[ ! -s "$S/curl.log" ] && ok || bad "gitleaks present: nothing is downloaded ($(cat "$S/curl.log"))"
[ ! -s "$S/docker.log" ] && ok || bad "docker is never called ($(cat "$S/docker.log"))"

# 2. docker installed and usable, a compose file present, and an endpoint set: still no container work, no endpoint call
new_state
run_heal GUARDS_ENDPOINT=http://127.0.0.1:8700
[ "$(rcof)" = 0 ] && [ ! -s "$S/docker.log" ] && ! grep -q '127.0.0.1:8700' "$S/curl.log" && ok || bad "an endpoint setting is ignored: no docker call, no request to it ($(cat "$S/docker.log" "$S/curl.log"))"
[ ! -e "$T/home/.config/gramatr-guards/injection-guard.env" ] && [ ! -d "$T/home/.local/share/gramatr-guards/metrics" ] && ok || bad "no env file or metrics directory is created"
! grep -qiE 'guards-unified|docker|health' "$S/err" && ok || bad "no word about a service or container on stderr ($(cat "$S/err"))"

# 3. plugin behind upstream: one note on stdout, as SessionStart context
new_state; echo deadbeefdeadbeefdeadbeefdeadbeefdeadbeef > "$S/remote_head"
run_heal
[ "$(jq -r '.hookSpecificOutput.hookEventName' "$S/out" 2>/dev/null)" = SessionStart ] && ok || bad "update note: SessionStart output"
jq -r '.hookSpecificOutput.additionalContext' "$S/out" 2>/dev/null | grep -q "newer version of the guards plugin" && ok || bad "plugin update note when upstream differs"
[ "$(rcof)" = 0 ] && ok || bad "update note: exit 0"

# 4. upstream equal to the installed commit: no note
new_state; echo guards0123456789abcdef > "$S/remote_head"   # the installed plugin root is .../guards (its name is the commit in a real install)
run_heal
[ ! -s "$S/out" ] && ok || bad "installed equals upstream: no note"

# 5. no gitleaks and no network: warns, exit 0, falls back without crashing
new_state
NO_GITLEAKS=1 run_heal
[ "$(rcof)" = 0 ] && ok || bad "no gitleaks, no network: exit 0 (got $(rcof))"
grep -qi 'gitleaks' "$S/err" && ok || bad "no gitleaks: a warning is logged"
! grep -q 'guards-unified is ever down' "$S/err" && ok || bad "the warning does not blame a service"

# 6. jq missing: warns, exit 0
new_state
NO_JQ=1 run_heal
[ "$(rcof)" = 0 ] && ok || bad "no jq: exit 0"
grep -q 'jq not found' "$S/err" && ok || bad "no jq: a warning is logged"
! grep -q 'guards-unified' "$S/err" && ok || bad "the jq warning does not mention a service"

# 7. the off switch: one notice, nothing else
new_state
mkdir -p "$T/home/.local/share/gramatr-guards"; echo "$(( $(date +%s) + 600 ))" > "$T/home/.local/share/gramatr-guards/disabled"
run_heal
jq -r '.hookSpecificOutput.additionalContext' "$S/out" 2>/dev/null | grep -q 'switched OFF' && [ ! -s "$S/curl.log" ] && ok || bad "switched off: one notice and no work"
rm -f "$T/home/.local/share/gramatr-guards/disabled"

echo "guards-selfheal: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
