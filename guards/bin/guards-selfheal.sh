#!/usr/bin/env bash
# guards/bin/guards-selfheal.sh — SessionStart hook.
#
# Makes sure the local scanner has what it needs, once per session start:
# the patched gitleaks (installed to ~/.local/bin and checked against the
# hashes this plugin carries), a warning if jq is missing, and a note when
# the installed plugin is behind upstream. There is no service and no
# container to manage.
#
# Idempotent "check state, fix if needed" run every session start.
#
# Exits 0 always — a self-heal failure must never block a Claude Code
# session from starting. Failures are logged to stderr.

set -uo pipefail

# The temporary off switch (coordination#133): while the guards are off there is nothing to heal. Say so once per
# session start, so it is not forgotten, and stop.
# shellcheck source=guards/hooks/disable-lib.sh
if . "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../hooks/disable-lib.sh" 2> /dev/null && guards_disabled; then
  printf '{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"guards: the guards are switched OFF (guards-switch), so nothing in this session is scanned, redacted or blocked. Turn them back on with: guards-switch on"}}\n'
  exit 0
fi

# A short, stable command for the off switch (coordination#133): a small launcher on PATH that always runs the newest
# installed copy, because the plugin's own path holds a version hash that changes with every update. Created only when
# ~/.local/bin exists and the name is free or already ours. Failure is not an error.
bash "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/guards-switch.sh" install-launcher > /dev/null 2>&1 || true

log() { echo "guards-selfheal: $*" >&2; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GUARDS_ROOT="$(dirname "$SCRIPT_DIR")"

# Set by check_plugin_update() below, read at
# the very end of the script to build one additionalContext note.
# Empty means "nothing to report" -- most sessions, most of the time.
# This exists because a stale pull or a behind-latest plugin used to
# be visible only in stderr nobody reads (or not at all, when the
# fail-open fallback silently kept a stale cached image). Surfacing it
# in-session is what actually lets the agent tell the user, or act.
PLUGIN_UPDATE_NOTE=""

# --- gitleaks and jq. The scanner (vendor/secret-guard-core/scan.sh) runs without
# gitleaks (the built-in private-key and key-name passes), but vendor token formats
# need it, so gitleaks gets an actual auto-install attempt, not just a warning.
# jq is warn-only: it is a hard dependency of this script too, so a machine
# actually missing it would already be failing loudly elsewhere. ---
GITLEAKS_VERSION="8.30.1"

# The patched build (issue #55). guards-unified publishes standalone gitleaks binaries built
# from the same recipe as the image's gitleaks (patched Go modules; the upstream release binary
# bundles modules with known HIGH CVEs). The binary is checked against SHA-256 values THIS
# repository carries (vendor/secret-guard-core/gitleaks-assets.sha256, kept equal to
# guards-unified's docs/gitleaks-assets.sha256 by a CI check), not against a checksum served
# beside the download, so a tampered release page cannot pass. Any failure returns non-zero
# and the caller falls back to the upstream binary with a warning.
GITLEAKS_ASSETS_URL="${GUARDS_GITLEAKS_ASSETS_URL:-https://github.com/gramatr/guards-unified/releases/latest/download}"
GITLEAKS_ASSETS_SHA="${GUARDS_GITLEAKS_ASSETS_SHA:-$GUARDS_ROOT/vendor/secret-guard-core/gitleaks-assets.sha256}"

file_sha256() { # file_sha256 FILE -> hash on stdout (macOS has no sha256sum by default)
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
  else
    shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
  fi
}

# _install_patched_in TMP OS ARCH INSTALL_DIR -- no traps, so the caller removes TMP.
_install_patched_in() {
  local tmp="$1" os="$2" arch="$3" install_dir="$4" want got name
  if [ ! -r "$GITLEAKS_ASSETS_SHA" ]; then
    log "patched gitleaks: hash file $GITLEAKS_ASSETS_SHA is missing"
    return 1
  fi
  want="$(grep -v '^[[:space:]]*#' "$GITLEAKS_ASSETS_SHA" | awk -v k="${os}_${arch}" '$2 == k {print $1}')"
  if [ -z "$want" ]; then
    log "patched gitleaks: no recorded hash for ${os}_${arch}"
    return 1
  fi
  name="gitleaks-patched_${GITLEAKS_VERSION}_${os}_${arch}.tar.gz"
  if ! curl -fsSL -m 60 -o "$tmp/$name" "${GITLEAKS_ASSETS_URL}/${name}" 2>/dev/null; then
    log "patched gitleaks: ${name} is not available from ${GITLEAKS_ASSETS_URL}"
    return 1
  fi
  if ! tar -xzf "$tmp/$name" -C "$tmp" gitleaks 2>/dev/null || [ ! -f "$tmp/gitleaks" ] || [ -L "$tmp/gitleaks" ]; then
    log "patched gitleaks: ${name} did not contain a plain gitleaks file"
    return 1
  fi
  got="$(file_sha256 "$tmp/gitleaks")"
  if [ "$got" != "$want" ]; then
    log "WARNING: patched gitleaks ${os}_${arch} does not match the hash this plugin carries (expected ${want}, got '${got}') — not installing it."
    return 1
  fi
  mkdir -p "$install_dir" && mv "$tmp/gitleaks" "$install_dir/gitleaks" && chmod +x "$install_dir/gitleaks" || return 1
  return 0
}

install_patched_gitleaks() { # install_patched_gitleaks OS ARCH INSTALL_DIR
  local tmp rc
  tmp="$(mktemp -d)" || return 1
  _install_patched_in "$tmp" "$1" "$2" "$3"
  rc=$?
  rm -rf "$tmp"
  return "$rc"
}

ensure_gitleaks() {
  if command -v gitleaks >/dev/null 2>&1; then
    return 0
  fi

  local os arch
  case "$(uname -s)" in
    Linux) os="linux" ;;
    Darwin) os="darwin" ;;
    *) log "WARNING: gitleaks not found on PATH and auto-install isn't supported on $(uname -s) — vendor token formats will not be checked. Install manually: https://github.com/gitleaks/gitleaks#installing"; return 1 ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch="x64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) log "WARNING: gitleaks not found on PATH and auto-install doesn't recognize this machine's arch ($(uname -m)) — vendor token formats will not be checked. Install manually: https://github.com/gitleaks/gitleaks#installing"; return 1 ;;
  esac

  local install_dir="$HOME/.local/bin"
  if install_patched_gitleaks "$os" "$arch" "$install_dir"; then
    if command -v gitleaks >/dev/null 2>&1; then
      log "Installed patched gitleaks v${GITLEAKS_VERSION} to $install_dir/gitleaks."
    else
      log "Installed patched gitleaks v${GITLEAKS_VERSION} to $install_dir/gitleaks, but $install_dir isn't on this shell's PATH yet — add it (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\" in your shell profile) for the scanner to actually find it."
    fi
    return 0
  fi
  log "WARNING: the patched gitleaks could not be installed; falling back to the upstream v${GITLEAKS_VERSION} release, which bundles Go modules with known HIGH CVEs."
  local base="gitleaks_${GITLEAKS_VERSION}_${os}_${arch}"
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN

  local release_url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
  if ! curl -sSL -m 30 -o "$tmp/${base}.tar.gz" "${release_url}/${base}.tar.gz" 2>/dev/null \
    || ! curl -sSL -m 30 -o "$tmp/checksums.txt" "${release_url}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" 2>/dev/null; then
    log "WARNING: failed to download gitleaks v${GITLEAKS_VERSION} — vendor token formats will not be checked. Install manually: https://github.com/gitleaks/gitleaks#installing"
    return 1
  fi

  # Verify against the release's own published checksums before
  # extracting anything — this is a binary we're about to put on PATH
  # and execute, not just data.
  local expected actual
  expected="$(grep " ${base}.tar.gz\$" "$tmp/checksums.txt" | awk '{print $1}')"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$tmp/${base}.tar.gz" 2>/dev/null | awk '{print $1}')"
  else
    # macOS has no sha256sum by default.
    actual="$(shasum -a 256 "$tmp/${base}.tar.gz" 2>/dev/null | awk '{print $1}')"
  fi
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    log "WARNING: gitleaks v${GITLEAKS_VERSION} download failed checksum verification (expected '${expected:-none found}', got '$actual') — not installing it. Install manually: https://github.com/gitleaks/gitleaks#installing"
    return 1
  fi

  if ! tar -xzf "$tmp/${base}.tar.gz" -C "$tmp" gitleaks 2>/dev/null; then
    log "WARNING: gitleaks v${GITLEAKS_VERSION} archive failed to extract — install manually: https://github.com/gitleaks/gitleaks#installing"
    return 1
  fi

  mkdir -p "$install_dir"
  mv "$tmp/gitleaks" "$install_dir/gitleaks"
  chmod +x "$install_dir/gitleaks"

  if command -v gitleaks >/dev/null 2>&1; then
    log "Installed UPSTREAM (unpatched) gitleaks v${GITLEAKS_VERSION} to $install_dir/gitleaks."
  else
    log "Installed UPSTREAM (unpatched) gitleaks v${GITLEAKS_VERSION} to $install_dir/gitleaks, but $install_dir isn't on this shell's PATH yet — add it (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\" in your shell profile) for the scanner to actually find it."
  fi
}

ensure_gitleaks

if ! command -v jq >/dev/null 2>&1; then
  log "WARNING: jq not found on PATH — vendor token formats will not be checked. Install jq."
fi

check_plugin_update() {
  # GUARDS_ROOT's own basename is this installed plugin's commit --
  # Claude Code resolves ${CLAUDE_PLUGIN_ROOT} to exactly this path
  # (.../guards/<commit>/...) before invoking this script, confirmed
  # from the session's own debug log (see README). Compare against
  # the marketplace repo's current main, bounded so an unreachable
  # network can't hang SessionStart -- same fail-open posture as
  # everything else here: no network, no verdict, not an error.
  local installed_commit latest_commit
  installed_commit="$(basename "$GUARDS_ROOT")"
  # macOS has no `timeout`: without it the check used to fail silently and never produced the note.
  if command -v timeout >/dev/null 2>&1; then
    latest_commit="$(timeout 5 git ls-remote https://github.com/gramatr/claude-plugin-guards.git main 2>/dev/null | awk '{print $1}')"
  else
    latest_commit="$(git ls-remote https://github.com/gramatr/claude-plugin-guards.git main 2>/dev/null | awk '{print $1}')"
  fi
  if [ -z "$latest_commit" ]; then
    return 0
  fi
  case "$latest_commit" in
    "$installed_commit"*) return 0 ;;
  esac
  PLUGIN_UPDATE_NOTE="A newer version of the guards plugin is available upstream (installed: ${installed_commit}; latest on main: ${latest_commit:0:12}). This session is running the installed one -- \`claude plugin marketplace update gramatr-guards && claude plugin update guards\`, then a restart, applies the newer one."
}

check_plugin_update

# Factual statements, not imperative instructions — additionalContext
# feeds back into the model's own context, and imperative phrasing
# there is exactly the shape a prompt-injection defense watches for.
# This hook has no business tripping that itself (same reasoning as
# userpromptsubmit-guard.sh's own additionalContext).
if [ -n "$PLUGIN_UPDATE_NOTE" ]; then
  if command -v jq >/dev/null 2>&1; then
    jq -n --arg ctx "$PLUGIN_UPDATE_NOTE" '{
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: $ctx
      }
    }'
  else
    log "$PLUGIN_UPDATE_NOTE"
  fi
fi

exit 0
