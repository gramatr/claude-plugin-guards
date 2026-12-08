#!/usr/bin/env bash
# guards/hooks/userpromptsubmit-guard.sh — UserPromptSubmit hook.
#
# ADVISORY ONLY — does NOT prevent a detected secret from reaching the
# model/API. This was a deliberate change from the original design
# (which blocked outright): confirmed directly against Claude Code's
# own hooks docs that UserPromptSubmit has no way to rewrite or remove
# part of the prompt — "can't replace the prompt; it only injects
# additionalContext alongside it," unchanged. So the real choice for
# this event is binary: block the WHOLE prompt, or let it through
# unchanged with a note. This file does the latter, on purpose, not
# because redaction was attempted and failed.
#
# Chosen explicitly over blocking, knowingly: a detected secret still
# gets submitted and sent to the API exactly as typed. The
# additionalContext note only makes the agent (and transitively, via
# the agent's own response, the user) AWARE that a secret-shaped value
# was present — it does not stop the exposure, which already happened
# the moment the prompt was submitted. If the secret is real, treat it
# as potentially logged by this point and rotate it; the hook
# producing a note after the fact doesn't undo that.
#
# SECRET FINDINGS ONLY: the prompt is scanned by the bundled scanner on this
# machine (secret-scan-lib.sh); nothing leaves it. PII and prompt injection are
# not checked here or anywhere else in this plugin.
#
# FAILS OPEN: this hook never blocks anything, so a scanner that cannot run, or
# runs out of time, just means no note gets added.

set -uo pipefail

# The temporary off switch (coordination#133): the person turns every hook off for a while with bin/guards-switch.sh.
# Exiting 0 with no output allows the call and leaves tool output as it is. Before the deadline wrapper on purpose.
# shellcheck source=guards/hooks/disable-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/disable-lib.sh" 2> /dev/null && guards_disabled && exit 0

# Own deadline below the hook timeout in hooks.json: Claude Code fails open when
# a hook outlives it. Re-runs this script bounded; see deadline-lib.sh.
# shellcheck source=guards/hooks/deadline-lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/deadline-lib.sh" && guards_deadline silent 10
# Local scan budget inside that deadline (secret-scan-lib.sh).
export SS_LOCAL_TIMEOUT="${SS_LOCAL_TIMEOUT:-8}"

RAW="$(cat)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARDS_ROOT="$(dirname "$SCRIPT_DIR")"
SECRET_SCAN="$GUARDS_ROOT/vendor/secret-guard-core/scan.sh"

# Advisory only: without jq the prompt cannot be read or the note built, so the
# hook stays silent (a line on stderr, shown in debug output) and never blocks.
command -v jq >/dev/null 2>&1 || { echo "guards userpromptsubmit-guard: jq is not installed; the advisory prompt check is skipped" >&2; exit 0; }

PROMPT="$(printf '%s' "$RAW" | jq -r '.prompt // ""' 2>/dev/null)"
if [ -z "$PROMPT" ]; then
  exit 0
fi

WORK="$(mktemp -d 2>/dev/null)" || exit 0
trap 'rm -rf "$WORK"' EXIT
# shellcheck disable=SC2034  # read by secret_scan in secret-scan-lib.sh
SS_WORK="$WORK"
# shellcheck source=guards/hooks/secret-scan-lib.sh
. "$SCRIPT_DIR/secret-scan-lib.sh"

# The text goes to the scanner through a file, never as an argument, because one
# argument cannot exceed about 128 KB. The prompt is cut at 900000 bytes (the head
# is what a person types or pastes first).
printf '%s' "$PROMPT" | head -c 900000 > "$WORK/prompt.txt"
secret_scan "$WORK/prompt.txt" || exit 0
[ "$SS_CHANGED" -eq 1 ] || exit 0

# Factual statement, not an imperative instruction — additionalContext
# feeds back into the model's own context, and imperative phrasing
# there is exactly the shape a prompt-injection defense watches for.
# This hook has no business tripping that itself.
jq -n '{
  hookSpecificOutput: {
    hookEventName: "UserPromptSubmit",
    additionalContext: "userpromptsubmit-guard detected a secret-shaped value in this prompt. The prompt was submitted unchanged -- this note does not prevent or undo that. If the value is a real, live credential, it should be treated as exposed and rotated."
  }
}'
exit 0
