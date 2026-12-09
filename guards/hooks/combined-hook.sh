#!/usr/bin/env bash
# guards/hooks/combined-hook.sh — the ONE PostToolUse hook this plugin
# registers, not three separate ones.
#
# WHY ONE HOOK, NOT THREE: confirmed directly against Claude Code's own
# docs (code.claude.com/docs/en/hooks) before building this — multiple
# hooks matched on the same event run in PARALLEL, each receiving the
# SAME original (unmodified) tool output, and the docs explicitly state
# the resolution order when more than one hook returns
# updatedToolOutput for the same call is UNDEFINED ("it doesn't say
# which one wins"). The docs' own recommendation: "use one hook that
# performs the rewrite" for deterministic behavior. Confirmed this same
# problem applies to PreToolUse's updatedInput too, not just
# PostToolUse's updatedToolOutput — see sendmessage-guard.sh's own
# comments for how that was found.
#
# SECRETS ONLY, ON THIS MACHINE: the scan is the bundled scanner
# (vendor/secret-guard-core/scan.sh, with the gitleaks that bin/guards-selfheal.sh
# installs) run locally through secret-scan-lib.sh. No service, no network. Secrets are
# always hard-redacted: a leaked key is binary and costly regardless of context.
# There are no PII or prompt-injection checks in this plugin.
#
# WHY BASH-ONLY FOR v1: the updatedToolOutput schema is PER TOOL, and
# only Bash's shape is confirmed from the docs — a structured object,
# NOT a bare string:
#   {"stdout": "...", "stderr": "...", "interrupted": false, "isImage": false}
# "a value that doesn't match the tool's output schema is ignored and
# the original output is used" — so returning a bare string here (as
# each sibling repo's standalone hook.sh does) would have been silently
# ignored by Claude Code the whole time if it had ever been wired into
# a real settings.json. Read/Grep/WebFetch's exact shapes are NOT
# confirmed from the docs as of this writing; rather than guess and
# ship something that silently no-ops the same way, this hook exits 0
# (pass through) for any non-Bash tool. See README "Known limitations."

set -uo pipefail

# The temporary off switch (coordination#133): the person turns every hook off for a while with bin/guards-switch.sh.
# Exiting 0 with no output allows the call and leaves tool output as it is. Before the deadline wrapper on purpose.
# shellcheck source=guards/hooks/disable-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/disable-lib.sh" 2> /dev/null && guards_disabled && exit 0

# Own deadline below the hook timeout in hooks.json: Claude Code fails open when
# a hook outlives it. Re-runs this script bounded; see deadline-lib.sh.
# shellcheck source=guards/hooks/deadline-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/deadline-lib.sh" && guards_deadline withhold-bash 10
# Local scan budget inside that deadline (secret-scan-lib.sh).
export SS_LOCAL_TIMEOUT="${SS_LOCAL_TIMEOUT:-6}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARDS_ROOT="$(dirname "$SCRIPT_DIR")"
SECRET_SCAN="$GUARDS_ROOT/vendor/secret-guard-core/scan.sh"

RAW="$(cat)"
# shellcheck source=guards/hooks/json-lib.sh
. "$SCRIPT_DIR/json-lib.sh"
# shellcheck source=guards/hooks/secret-scan-lib.sh
. "$SCRIPT_DIR/secret-scan-lib.sh"
if [ "$HAVE_JQ" -eq 0 ]; then
  # Redaction rewrites JSON, which needs jq: withhold a result with credential
  # material, pass a clean one with a note (json-lib.sh).
  [ "$(jfield tool_name)" = "Bash" ] || exit 0
  nojq_post_guard combined-hook bash "$SECRET_SCAN"
fi

TOOL_NAME="$(printf '%s' "$RAW" | jq -r '.tool_name // ""' 2>/dev/null)"
if [ "$TOOL_NAME" != "Bash" ]; then
  exit 0
fi

STDOUT="$(printf '%s' "$RAW" | jq -r '.tool_response.stdout // ""' 2>/dev/null)"
STDERR="$(printf '%s' "$RAW" | jq -r '.tool_response.stderr // ""' 2>/dev/null)"
INTERRUPTED="$(printf '%s' "$RAW" | jq -r '.tool_response.interrupted // false' 2>/dev/null)"
IS_IMAGE="$(printf '%s' "$RAW" | jq -r '.tool_response.isImage // false' 2>/dev/null)"

# Gate on whether EITHER stdout or stderr is non-empty, not just
# stdout -- a secret landing in stderr (e.g. a CLI tool that logs a
# token to stderr on error) would otherwise get no coverage.
if [ -z "$STDOUT" ] && [ -z "$STDERR" ]; then
  exit 0
fi

# This hook runs on EVERY Bash call, so the scan must stay cheap. It reads up to
# SECRET_MAX_BYTES (256 KB) of each of stdout and stderr; the rest is passed through
# with a disclosure, never silently assumed clean.
SECRET_MAX_BYTES="${SECRET_MAX_BYTES:-262144}"
FAST_WORK="$(mktemp -d 2>/dev/null)" || FAST_WORK=""
# Registered now so every early `exit 0` below still cleans up; the final trap
# further down repeats this and adds the output files.
trap '[ -n "$FAST_WORK" ] && rm -rf "$FAST_WORK"' EXIT
# shellcheck disable=SC2034  # read by secret_scan in secret-scan-lib.sh
SS_WORK="$FAST_WORK"

# scan_and_redact TEXT -- sets, as side effects:
#   SCAN_RESULT_TEXT      the (possibly redacted/annotated) text
#   SCAN_RESULT_CHANGED   1 if SCAN_RESULT_TEXT differs from the input, else 0
# stdout and stderr each get the SAME handling via this one call, rather than two
# copies of the logic drifting apart. Every intermediate is `local`: calling this
# twice in a row must never let one call's leftover state leak into the other's.
scan_and_redact() {
  local text="$1" w="$FAST_WORK" full_len remainder="" truncated=0 changed=0 current

  full_len="$(printf '%s' "$text" | wc -c)"
  if [ "$full_len" -gt "$SECRET_MAX_BYTES" ]; then
    printf '%s' "$text" | head -c "$SECRET_MAX_BYTES" > "$w/in.txt"
    remainder="$(printf '%s' "$text" | tail -c "+$((SECRET_MAX_BYTES + 1))"; printf x)"
    remainder="${remainder%x}"
    truncated=1
  else
    printf '%s' "$text" > "$w/in.txt"
  fi

  if secret_scan "$w/in.txt"; then
    current="$(cat "$SS_OUT"; printf x)"; current="${current%x}"
    [ "$SS_CHANGED" -eq 1 ] && changed=1
  else
    # Out of time: no budget is left for another attempt, so the deadline outcome (withhold) applies now.
    [ "${SS_TIMED_OUT:-0}" -eq 1 ] && exit 124
    echo "combined-hook: the local scanner could not run (${SECRET_SCAN} missing or failing), output passed unscanned (fail-open)" >&2
    current="$text"; remainder=""; truncated=0
  fi

  if [ "$truncated" -eq 1 ]; then
    current="⚠️  Only the first ${SECRET_MAX_BYTES} bytes of this output were scanned for secrets (it's ${full_len} bytes total) -- the remainder was NOT scanned. Review it yourself before assuming it's clean.

---
${current}${remainder}"
    changed=1
  fi

  SCAN_RESULT_TEXT="$current"
  SCAN_RESULT_CHANGED="$changed"
}

CHANGED=0
NEW_STDOUT="$STDOUT"
NEW_STDERR="$STDERR"

if [ -n "$STDOUT" ]; then
  scan_and_redact "$STDOUT"
  NEW_STDOUT="$SCAN_RESULT_TEXT"
  [ "$SCAN_RESULT_CHANGED" -eq 1 ] && CHANGED=1
fi

if [ -n "$STDERR" ]; then
  scan_and_redact "$STDERR"
  NEW_STDERR="$SCAN_RESULT_TEXT"
  [ "$SCAN_RESULT_CHANGED" -eq 1 ] && CHANGED=1
fi

[ "$CHANGED" -eq 0 ] && exit 0

# --rawfile instead of --arg: an output value large enough to exceed
# Linux's per-argument MAX_ARG_STRLEN (~128KB) would otherwise crash
# this final jq call with E2BIG -- silently losing whatever redaction
# just happened above, since Claude Code falls back to the ORIGINAL
# unredacted output when a hook fails. --rawfile reads the value from
# a file, bypassing argv entirely; no size ceiling on what this hook
# can safely return.
STDOUT_OUT_FILE="$(mktemp)"
STDERR_OUT_FILE="$(mktemp)"
trap 'rm -f "$STDOUT_OUT_FILE" "$STDERR_OUT_FILE"; [ -n "$FAST_WORK" ] && rm -rf "$FAST_WORK"' EXIT
printf '%s' "$NEW_STDOUT" > "$STDOUT_OUT_FILE"
printf '%s' "$NEW_STDERR" > "$STDERR_OUT_FILE"

jq -n \
  --rawfile stdout "$STDOUT_OUT_FILE" \
  --rawfile stderr "$STDERR_OUT_FILE" \
  --argjson interrupted "$INTERRUPTED" \
  --argjson isImage "$IS_IMAGE" \
  '{hookSpecificOutput: {hookEventName: "PostToolUse", updatedToolOutput: {stdout: $stdout, stderr: $stderr, interrupted: $interrupted, isImage: $isImage}}}'
