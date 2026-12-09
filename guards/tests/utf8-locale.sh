#!/usr/bin/env bash
# guards/tests/utf8-locale.sh — find a UTF-8 locale that this machine really has. Sourced by the tests that need one.
#
# Locale names differ by OS: Linux has C.UTF-8, macOS has no such locale and bash silently falls back to C for any
# name it does not know. A test that names a locale therefore can run under C without saying so. This finds one
# at run time and proves it is multibyte: a three-byte character must have length 1 under it.
#
#   find_utf8_locale   prints the name of a working UTF-8 locale and returns 0; returns 1 if there is none
#   require_utf8_locale   sets UTF8_LOCALE; if there is none, a CI run fails loudly (return 1) and a local run
#                      prints a skip notice (return 2)

_utf8_works() { # _utf8_works NAME -> 0 when a 3-byte character is one character under NAME and its charmap is UTF-8
  [ "$(LC_ALL="$1" locale charmap 2>/dev/null)" = "UTF-8" ] &&
    [ "$(LC_ALL="$1" bash -c 'x=日; echo ${#x}' 2>/dev/null)" = 1 ]
}

find_utf8_locale() {
  local cand
  for cand in "${LC_ALL:-}" "${LANG:-}"; do
    case "$cand" in *[Uu][Tt][Ff]-8* | *[Uu][Tt][Ff]8*) _utf8_works "$cand" && { printf '%s\n' "$cand"; return 0; } ;; esac
  done
  while IFS= read -r cand; do
    _utf8_works "$cand" && { printf '%s\n' "$cand"; return 0; }
  done < <(locale -a 2>/dev/null | grep -i -E 'utf-?8')
  return 1
}

require_utf8_locale() {
  UTF8_LOCALE="$(find_utf8_locale)" && return 0
  # shellcheck disable=SC2034  # read by the sourcing test
  UTF8_LOCALE=""
  if [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "FAIL: no working UTF-8 locale on this CI machine (locale -a: $(locale -a 2>/dev/null | tr '\n' ' '))"
    return 1
  fi
  echo "SKIP: no working UTF-8 locale on this machine; the multibyte checks did not run"
  return 2
}
