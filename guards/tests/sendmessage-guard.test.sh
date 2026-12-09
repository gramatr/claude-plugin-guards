#!/usr/bin/env bash
# guards/tests/sendmessage-guard.test.sh — the SendMessage PreToolUse hook
# (hooks/sendmessage-guard.sh).
#
# Pins what the hook is documented to do: redact secrets in each of
# message/summary/content independently with the bundled scanner, cap the
# summary at 200 chars, leave a clean message completely alone, scan an
# identical field once, and pass the message through (open) when no scanner is
# on disk. There is no service, and no PII note. All values are fabricated at
# run time. Needs: bash, jq.
#
# GUARDS_TEST_HOOKS_DIR=/path/to/other/hooks runs the same cases against a
# different copy of the hooks (used for the negative controls in the PR).

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOKS_SRC="${GUARDS_TEST_HOOKS_DIR:-$HERE/../hooks}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export HOME="$T/home"; mkdir -p "$HOME"
unset GUARDS_DISABLE

# The hook finds scan.sh relative to itself, so run a copy in a throwaway tree whose scan.sh is the real one,
# behind a wrapper that counts how often it ran.
mkdir -p "$T/p/guards/hooks" "$T/p/guards/vendor/secret-guard-core"
cp "$HOOKS_SRC"/*.sh "$HOOKS_SRC"/*.awk "$HOOKS_SRC"/*.tsv "$T/p/guards/hooks/" 2>/dev/null
cp "$HOOKS_SRC/../vendor/secret-guard-core/scan.sh" "$T/p/guards/vendor/secret-guard-core/scan.real.sh"
HOOK="$T/p/guards/hooks/sendmessage-guard.sh"
SCAN="$T/p/guards/vendor/secret-guard-core/scan.sh"
cat > "$SCAN" <<SH
#!/usr/bin/env bash
echo run >> "$T/scan-runs"
exec bash "$T/p/guards/vendor/secret-guard-core/scan.real.sh"
SH
chmod +x "$SCAN"

pass=0 fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; }

hook() { # hook INPUT_JSON [ENV...] -> raw hook stdout
  jq -nc --argjson i "$1" '{tool_name:"SendMessage", tool_input:$i}' | env "${@:2}" bash "$HOOK" 2>/dev/null
}
jqo() { printf '%s' "$1" | jq -r "$2" 2>/dev/null; }
runs() { if [ -f "$T/scan-runs" ]; then wc -l < "$T/scan-runs" | tr -d ' '; else echo 0; fi; }

VAL="Tq7vN2xLm9Kd4RzP8wYb"        # fabricated here, never a real credential
SEC="DB_PASSWORD=$VAL"
R="***REDACTED:SECRET***"

# 1. clean message: no output, input untouched
out="$(hook '{"to":"a","message":"all good","summary":"fine"}')"
[ -z "$out" ] && ok || bad "clean input produces no rewrite (got: $out)"

# 2. other tools and empty payloads are ignored
out="$(jq -nc '{tool_name:"Bash",tool_input:{command:"x"}}' | bash "$HOOK")"
[ -z "$out" ] && ok || bad "a non-SendMessage call is ignored"
out="$(hook '{"to":"a","message":"","summary":"","content":""}')"
[ -z "$out" ] && ok || bad "all-empty fields produce no output"

# 3. secret in message: allowed with the redacted input and a disclosure
out="$(hook "{\"to\":\"a\",\"message\":\"key $SEC end\"}")"
[ "$(jqo "$out" '.hookSpecificOutput.permissionDecision')" = allow ] && ok || bad "a finding: the decision is allow (never deny)"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.message')" = "key DB_PASSWORD=$R end" ] && ok || bad "secret in message is redacted ($(jqo "$out" '.hookSpecificOutput.updatedInput.message'))"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.to')" = a ] && ok || bad "other input fields are preserved"
jqo "$out" '.hookSpecificOutput.additionalContext' | grep -q "secret was found and redacted" && ok || bad "a finding: the redaction is disclosed"
case "$out" in *"$VAL"*) bad "the original secret value must not appear anywhere in the output" ;; *) ok ;; esac

# 4. each field is scanned from its own content, independently
out="$(hook "{\"to\":\"a\",\"message\":\"clean body\",\"summary\":\"s $SEC\",\"content\":\"c $SEC\"}")"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.message')" = "clean body" ] && ok || bad "a clean message is not overwritten by another field's result"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.summary')" = "s DB_PASSWORD=$R" ] && ok || bad "secret in summary alone is redacted"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.content')" = "c DB_PASSWORD=$R" ] && ok || bad "secret in content alone is redacted"
out="$(hook "{\"to\":\"a\",\"message\":\"\",\"summary\":\"s\",\"content\":\"c $SEC\"}")"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.content')" = "c DB_PASSWORD=$R" ] && ok || bad "empty message must not stop content from being scanned"
out="$(hook "{\"to\":\"a\",\"message\":\"m $SEC\",\"summary\":\"short label\",\"content\":\"c\"}")"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.summary')" = "short label" ] && ok || bad "an independent summary is not replaced by the message's text"

# 5. summary is capped at 200 characters on the redaction path
long="$(printf 'x%.0s' $(seq 1 300))"
out="$(hook "{\"to\":\"a\",\"message\":\"m $SEC\",\"summary\":\"$long $SEC\"}")"
n="$(jqo "$out" '.hookSpecificOutput.updatedInput.summary | length')"
[ "$n" = 200 ] && ok || bad "summary is truncated to 200 chars (got $n)"
# 5b. a too-long summary with nothing secret in it is cut to the limit too, and said so
out="$(hook "{\"to\":\"a\",\"message\":\"fine\",\"summary\":\"$long\"}")"
n="$(jqo "$out" '.hookSpecificOutput.updatedInput.summary | length')"
[ "$n" = 200 ] && jqo "$out" '.hookSpecificOutput.additionalContext' | grep -q "summary was cut to 200 characters" && ok || bad "a long clean summary is cut to 200 chars and disclosed (got $n)"

# 6. a field identical to the message is scanned once, not three times
rm -f "$T/scan-runs"
out="$(hook "{\"to\":\"a\",\"message\":\"m $SEC\",\"summary\":\"m $SEC\",\"content\":\"m $SEC\"}")"
[ "$(runs)" = 1 ] && ok || bad "identical fields are scanned once (scanner ran $(runs) times)"
[ "$(jqo "$out" '.hookSpecificOutput.updatedInput.summary')" = "m DB_PASSWORD=$R" ] && [ "$(jqo "$out" '.hookSpecificOutput.updatedInput.content')" = "m DB_PASSWORD=$R" ] && ok || bad "identical fields all come back redacted"

# 7. no PII note and no service note, whatever the message holds
out="$(hook '{"to":"a","message":"ask Jane Example at jane@example.invalid or +1 555 0100 about it"}')"
[ -z "$out" ] && ok || bad "personal data produces no note (this plugin has no PII check): $out"

# 8. no usable scanner: fields pass through unchanged (open), silently, and the hook does not crash
chmod -x "$SCAN"
out="$(hook "{\"to\":\"a\",\"message\":\"m $SEC\"}")"; rc=$?
[ "$rc" -eq 0 ] && [ -z "$out" ] && ok || bad "no scanner: the message passes with no output (rc=$rc, out=$out)"
chmod +x "$SCAN"

# 9. a scan that runs out of time is a deny (fail closed): the deadline wrapper answers for the hook
printf '#!/usr/bin/env bash\nsleep 30\n' > "$SCAN"
if command -v timeout >/dev/null 2>&1; then
  s0="$(date +%s)"
  out="$(hook '{"to":"a","message":"a plain sentence"}')"
  took=$(( $(date +%s) - s0 ))
  [ "$(jqo "$out" '.hookSpecificOutput.permissionDecision')" = deny ] && [ "$took" -le 14 ] && ok || bad "a hung scanner: deny within the hook timeout (${took}s, $out)"
else
  ok
fi

# An EXIT trap that expands an array which may still be empty is an unbound variable under set -u in bash 3.2 (macOS
# system bash): the trap prints an error on every run. Linux bash 5 accepts it, so check the source: a trap line must
# not expand "${NAME[@]}" bare, only as ${NAME[@]+"${NAME[@]}"}.
bare_trap_arrays() { grep -nE "^[[:space:]]*trap .*[^+]\"\\$\{[A-Za-z_]+\[@\]\}\"" "$@" 2>/dev/null; }
bare="$(bare_trap_arrays "$HOOKS_SRC"/*.sh "$HOOKS_SRC"/../bin/*.sh)"
[ -z "$bare" ] && ok || bad "a trap expands an array bare (breaks under set -u on bash 3.2): $bare"
# negative control: the checker does flag the old form
printf '%s\n' "trap 'rm -f \"\${TMP_FILES[@]}\"' EXIT" > "$T/old-trap.sh"
[ -n "$(bare_trap_arrays "$T/old-trap.sh")" ] && ok || bad "the bare-array trap checker does not flag the old form"
printf '%s\n' "trap 'rm -f \${TMP_FILES[@]+\"\${TMP_FILES[@]}\"}' EXIT" > "$T/new-trap.sh"
[ -z "$(bare_trap_arrays "$T/new-trap.sh")" ] && ok || bad "the bare-array trap checker flags the guarded form"

echo "sendmessage-guard: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
