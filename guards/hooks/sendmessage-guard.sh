#!/usr/bin/env bash
# guards/hooks/sendmessage-guard.sh — PreToolUse hook on SendMessage.
#
# REDACTS secrets in the outgoing message, summary and content, and tells the
# sender when it did: a leaked key is binary and costly regardless of context.
# The scan is the bundled scanner (vendor/secret-guard-core/scan.sh, with the
# gitleaks that bin/guards-selfheal.sh installs) run on this machine; nothing
# leaves it. There is no PII or prompt-injection check in this plugin.
#
# MUST remain the ONLY PreToolUse hook matched on SendMessage (or on a
# broad "*" that also matches it). Confirmed by actually testing, not
# assumed: with a second PreToolUse hook also registered on the same
# event (even one that emits no output at all), updatedInput was
# silently dropped and the original, unredacted message went through
# unchanged — the same "undefined resolution order across multiple
# hooks on one event" problem Claude Code's own docs already warn
# about for PostToolUse, now confirmed to apply here too. If this ever
# needs to coexist with another PreToolUse hook on SendMessage, they
# must be combined into one script, the same reason combined-hook.sh
# exists for the Bash PostToolUse case.
#
# EACH text-bearing field is scanned and redacted INDEPENDENTLY, from
# its OWN original content — not by copying one field's redacted
# result onto the others. `message`, `summary`, and `content` are NOT
# reliably "overlapping copies of the same text" (an earlier version
# of this script assumed they were, and copied `message`'s redacted
# text onto all three) — confirmed wrong by a real bug report
# (a user report): `summary` is a short,
# independently-authored label (the caller's example: ~38 chars) while
# `message` is the long body, and blanket-copying the longer field's
# redacted text into `summary` blew past its own schema's `maximum:
# 200` and failed validation outright, blocking every cross-session
# send that hit the redaction path. `summary` is STILL always
# hard-truncated to 200 chars after secret redaction, defensively —
# never trust a redaction step to respect a downstream schema's limit
# just because it shouldn't normally lengthen text much.

set -uo pipefail

# The temporary off switch (coordination#133): the person turns every hook off for a while with bin/guards-switch.sh.
# Exiting 0 with no output allows the call and leaves tool output as it is. Before the deadline wrapper on purpose.
# shellcheck source=guards/hooks/disable-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/disable-lib.sh" 2> /dev/null && guards_disabled && exit 0

# Own deadline below the hook timeout in hooks.json: Claude Code fails open when
# a hook outlives it. Re-runs this script bounded; see deadline-lib.sh.
# shellcheck source=guards/hooks/deadline-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/deadline-lib.sh" && guards_deadline deny 10

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARDS_ROOT="$(dirname "$SCRIPT_DIR")"
SECRET_SCAN="$GUARDS_ROOT/vendor/secret-guard-core/scan.sh"
SUMMARY_MAX=200

# Time budget inside the 10 s deadline (deadline-lib.sh): the local scans of
# all three fields must end by LOCAL_BY. Running out of time exits 124, which
# becomes a deny.
SM_T0="$(date +%s)"
LOCAL_BY=9

TMP_FILES=()
# ${arr[@]+...}: an empty array is an unbound variable under set -u in bash 3.2 (macOS system bash).
trap 'rm -f ${TMP_FILES[@]+"${TMP_FILES[@]}"}' EXIT

RAW="$(cat)"
# shellcheck source=guards/hooks/json-lib.sh
. "$SCRIPT_DIR/json-lib.sh"
TOOL_NAME="$(jfield tool_name)"
if [ "$TOOL_NAME" != "SendMessage" ]; then
  exit 0
fi
# Redaction rewrites the message JSON, which needs jq: deny a message with
# credential material, allow a clean one with a note (json-lib.sh).
[ "$HAVE_JQ" -eq 1 ] || nojq_pre_guard sendmessage-guard "$SECRET_SCAN"

MESSAGE="$(printf '%s' "$RAW" | jq -r '.tool_input.message // ""' 2>/dev/null)"
ORIGINAL_INPUT="$(printf '%s' "$RAW" | jq -c '.tool_input')"
# ORIGINAL_INPUT embeds the full, pre-redaction message/summary/content
# verbatim -- passing it via --argjson (argv) has the exact same
# MAX_ARG_STRLEN crash risk as the individual fields below. Written to
# a file once, read back via --rawfile + fromjson in the jq call
# that needs it.
ORIGINAL_INPUT_FILE="$(mktemp)"
TMP_FILES+=("$ORIGINAL_INPUT_FILE")
printf '%s' "$ORIGINAL_INPUT" > "$ORIGINAL_INPUT_FILE"
HAS_SUMMARY="$(printf '%s' "$RAW" | jq -r '.tool_input | has("summary")' 2>/dev/null)"
HAS_CONTENT="$(printf '%s' "$RAW" | jq -r '.tool_input | has("content")' 2>/dev/null)"
SUMMARY="$(printf '%s' "$RAW" | jq -r '.tool_input.summary // ""' 2>/dev/null)"
CONTENT="$(printf '%s' "$RAW" | jq -r '.tool_input.content // ""' 2>/dev/null)"

# Gate on whether ANY of the three fields is non-empty, not just
# message -- an earlier version exited here purely on `message` being
# empty, before summary/content were ever read, even though both are
# otherwise scanned completely independently once the hook does run.
# Confirmed live: {"message":"","summary":"s","content":"<secret>"}
# exited clean with zero output, the secret in content never looked
# at.
if [ -z "$MESSAGE" ] && [ -z "$SUMMARY" ] && [ -z "$CONTENT" ]; then
  exit 0
fi

# truncate_summary TEXT -- hard cap at SUMMARY_MAX chars, defensively,
# regardless of what redaction did to the text. jq's `.[0:N]` on a
# string slices by Unicode codepoint, not byte, matching how the
# SendMessage schema's own `maximum` is almost certainly counted.
truncate_summary() {
  jq -nr --arg t "$1" --argjson n "$SUMMARY_MAX" '$t[0:$n]'
}

# add_rawfile_arg NAME VALUE -- appends --rawfile NAME <tmpfile> to the
# JQ_ARGS array (tmpfile holding VALUE), tracked in TMP_FILES for
# cleanup on exit. Used instead of --arg for every field going into
# the FINAL updatedInput jq call below -- a field value (message,
# summary, or content) large enough to exceed Linux's per-argument
# MAX_ARG_STRLEN (~128KB) would otherwise crash that jq call with
# E2BIG, silently dropping whatever redaction was about to ship
# (Claude Code falls back to the ORIGINAL unredacted input when a
# PreToolUse hook fails). --rawfile reads from a file, bypassing argv
# entirely -- no size ceiling on what this hook can safely send back.
add_rawfile_arg() {
  local name="$1" value="$2" f
  f="$(mktemp)"
  printf '%s' "$value" > "$f"
  TMP_FILES+=("$f")
  JQ_ARGS+=(--rawfile "$name" "$f")
}

# scan_local_secret_only TEXT -- sets SCAN_OUT and SCAN_FOUND=0|1,
# via the vendored scanner (no network dependency).
scan_local_secret_only() {
  local text="$1" redacted
  SCAN_OUT="$text"
  SCAN_FOUND=0
  [ -z "$text" ] && return 0
  if [ -x "$SECRET_SCAN" ]; then
    local left=$((SM_T0 + LOCAL_BY - $(date +%s)))
    [ "$left" -ge 1 ] || exit 124
    local rc_file; rc_file="$(mktemp)"; TMP_FILES+=("$rc_file")
    if command -v timeout >/dev/null 2>&1; then
      redacted="$(printf '%s' "$text" | timeout -k 1 "$left" "$SECRET_SCAN" 2>/dev/null; echo "$?" > "$rc_file")"
      case "$(cat "$rc_file")" in 124|137) exit 124 ;; esac
    else
      redacted="$(printf '%s' "$text" | "$SECRET_SCAN" 2>/dev/null)"
    fi
    if [ -n "$redacted" ] && [ "$redacted" != "$text" ]; then
      SCAN_OUT="$redacted"
      SCAN_FOUND=1
    fi
  fi
}

ANY_SECRET=0
SUM_CHANGED=0
MERGE='{message: $msg}'
JQ_ARGS=()

scan_local_secret_only "$MESSAGE"
MSG_OUT="$SCAN_OUT"; MSG_FOUND="$SCAN_FOUND"
[ "$MSG_FOUND" -eq 1 ] && ANY_SECRET=1
add_rawfile_arg msg "$MSG_OUT"

if [ "$HAS_SUMMARY" = "true" ]; then
  if [ "$SUMMARY" = "$MESSAGE" ]; then
    SCAN_OUT="$MSG_OUT"; SCAN_FOUND="$MSG_FOUND"
  else
    scan_local_secret_only "$SUMMARY"
  fi
  [ "$SCAN_FOUND" -eq 1 ] && ANY_SECRET=1
  SUM_OUT="$(truncate_summary "$SCAN_OUT")"
  [ "$SUM_OUT" != "$SUMMARY" ] && SUM_CHANGED=1
  MERGE="$MERGE + {summary: \$sum}"
  add_rawfile_arg sum "$SUM_OUT"
fi

if [ "$HAS_CONTENT" = "true" ]; then
  if [ "$CONTENT" = "$MESSAGE" ]; then
    SCAN_OUT="$MSG_OUT"; SCAN_FOUND="$MSG_FOUND"
  else
    scan_local_secret_only "$CONTENT"
  fi
  [ "$SCAN_FOUND" -eq 1 ] && ANY_SECRET=1
  MERGE="$MERGE + {content: \$con}"
  add_rawfile_arg con "$SCAN_OUT"
fi

# Nothing redacted and nothing cut: let the message through untouched.
if [ "$ANY_SECRET" -eq 0 ] && [ "$SUM_CHANGED" -eq 0 ]; then
  exit 0
fi

REASON_PARTS=()
CTX_PARTS=()
if [ "$ANY_SECRET" -eq 1 ]; then
  REASON_PARTS+=("redacted secret")
  CTX_PARTS+=("A secret was found and redacted before send.")
fi
if [ "$SUM_CHANGED" -eq 1 ]; then
  REASON_PARTS+=("summary cut to ${SUMMARY_MAX} characters")
  CTX_PARTS+=("The summary was cut to ${SUMMARY_MAX} characters before send.")
fi
REASON="sendmessage-guard: $(printf '%s; ' "${REASON_PARTS[@]}")"
CTX="$(printf '%s ' "${CTX_PARTS[@]}")"

# additionalContext is written as a plain factual statement, not an
# imperative instruction, per Claude Code's own hooks docs: imperative
# phrasing in a field designed to inject context back into the model
# is exactly the shape a prompt-injection defense watches for, and
# this hook has no business tripping that itself.
jq -n \
  --rawfile orig_raw "$ORIGINAL_INPUT_FILE" \
  --arg reason "$REASON" \
  --arg ctx "$CTX" \
  "${JQ_ARGS[@]}" \
  "{
    hookSpecificOutput: {
      hookEventName: \"PreToolUse\",
      permissionDecision: \"allow\",
      permissionDecisionReason: \$reason,
      updatedInput: ((\$orig_raw | fromjson) + $MERGE),
      additionalContext: \$ctx
    }
  }"
exit 0
