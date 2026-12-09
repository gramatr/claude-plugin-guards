#!/usr/bin/env bash
# shellcheck disable=SC2034  # the SS_* variables are consumed by the scripts that source this file
# guards/hooks/secret-scan-lib.sh — sourced by the hooks; not run directly.
#
# secret_scan INFILE
#   Runs the bundled scanner (vendor/secret-guard-core/scan.sh, with the gitleaks
#   that bin/guards-selfheal.sh installs when it is on the machine) on INFILE,
#   on this machine, in this process's environment (SECRET_GUARD_ENV_VALUES=1,
#   so a value copied from a secret-named variable is redacted too). No
#   network, no service.
#
# Needs from the caller: SS_WORK (a writable temp dir) and SECRET_SCAN (path
# to the vendored scan.sh).
# Each hook sets SS_LOCAL_TIMEOUT (default 30 s) below its own deadline
# (deadline-lib.sh); SS_TIMED_OUT=1 means the scan ran out of time, as opposed
# to being unable to run.
# Sets:  SS_OUT (file with the redacted text), SS_RULES (space-separated
#        detector rule IDs, never values), SS_CHANGED (1 if SS_OUT differs
#        from INFILE), SS_TIMED_OUT.
# Returns 0 on success, 1 if the scanner could not run at all.

# ss_timeout SECS CMD... -- `timeout` where it exists; without it (macOS) the
# command just runs, still bounded by the hook's own deadline (deadline-lib.sh).
ss_timeout() {
  local secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then timeout -k 1 "$secs" "$@"; else "$@"; fi
}

secret_scan() {
  local in="$1" w="${SS_WORK:?SS_WORK not set}"
  local loc="$w/ss.loc.json" r
  SS_OUT="$w/ss.final.out"; SS_RULES=""; SS_CHANGED=0; SS_TIMED_OUT=0
  : > "$loc"

  [ -f "$SECRET_SCAN" ] || return 1
  # The scan runs under the session's own locale on purpose. LC_ALL=C is faster on bash 3.2 (macOS), but it
  # leaves quoted values unredacted when a multibyte delimiter such as U+3000 sits after the = sign (96 shapes in a
  # 1,152-case comparison against UTF-8). Speed is not worth a secret in the output; a scan that runs out of time
  # withholds the output instead (see deadline-lib.sh).
  # An ideographic space (U+3000, the bytes e3 80 80) is a blank to glibc's UTF-8 locales but not to macOS's, so
  # "KEY=<U+3000>"value"" left the quoted value unredacted there (the scanner's blank class does not match it). The
  # scanner is given a copy where that one character is an ordinary space; the copy is what SS_CHANGED is judged
  # against, so text that holds the character but no secret is neither altered nor reported as changed. The byte
  # sequence is matched under LC_ALL=C, so this does not depend on which locale the session has.
  local src="$in" u3=$'\xe3\x80\x80'
  if LC_ALL=C grep -q -F "$u3" "$in" 2>/dev/null; then
    LC_ALL=C sed "s/$u3/ /g" "$in" > "$w/ss.norm.in" 2>/dev/null && src="$w/ss.norm.in"
  fi
  SECRET_GUARD_ENV_VALUES=1 SECRET_GUARD_FINDINGS_JSON="$loc" \
    ss_timeout "${SS_LOCAL_TIMEOUT:-30}" bash "$SECRET_SCAN" < "$src" > "$SS_OUT" 2>"$w/ss.err" || {
      case $? in 124|137) SS_TIMED_OUT=1 ;; esac
      return 1
    }

  if [ -s "$loc" ] && grep -q RuleID "$loc"; then
    for r in $(grep -o '"RuleID":"[^"]*"' "$loc" | cut -d'"' -f4); do
      case " $SS_RULES " in *" $r "*) ;; *) SS_RULES="${SS_RULES:+$SS_RULES }$r" ;; esac
    done
  fi
  cmp -s "$src" "$SS_OUT" || SS_CHANGED=1
  return 0
}
