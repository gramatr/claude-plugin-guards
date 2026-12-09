#!/usr/bin/env bash
# guards/tests/build-pins.test.sh -- build inputs of this repo must be pinned.
#
# Every GitHub Actions `uses:` in .github must be a full 40-hex commit SHA.
# A self-check proves the rule fires.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/../.." || exit 1

check_actions() {
  grep -rnE '^[[:space:]-]*uses:[[:space:]]*[^[:space:]]+' "$1" --include='*.yml' --include='*.yaml' 2> /dev/null \
    | grep -vE 'uses:[[:space:]]*\./' \
    | grep -vE 'uses:[[:space:]]*[^[:space:]@]+@[0-9a-f]{40}([[:space:]]|$)' \
    | sed 's|^|floating action reference: |'
}

fail=0
out="$(check_actions .github)"; if [ -n "$out" ]; then printf '%s\n' "$out"; fail=1; fi

tdir="$(mktemp -d)"
trap 'rm -rf "$tdir"' EXIT
printf 'jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@%s # v4\n      - uses: ./.github/actions/x\n' "$(printf 'a%.0s' $(seq 1 40))" > "$tdir/w.yml"
n="$(check_actions "$tdir" | wc -l)"
if [ "$n" -ne 1 ]; then echo "FAIL: actions self-check expected 1 finding, got $n"; fail=1; fi

[ "$fail" -eq 0 ] && echo "build pins: ok" || echo "build pins: FAILED"
exit "$fail"
