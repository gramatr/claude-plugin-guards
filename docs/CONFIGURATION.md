# Configuration reference

Every environment variable the plugin's hooks, MCP server and self-heal script
read, with its default. Values here come from the scripts under `guards/`; if
the README and this page disagree, the scripts win.

## Where to set them

The hooks are processes started by Claude Code, so they inherit **the
environment Claude Code itself was started from**. Export a variable in your
shell before you launch `claude`, and restart the session to change it. The
override switches (`GUARDS_ALLOW_*`) work only this way on purpose: there is no
per-call bypass the agent could type for itself.

If you set variables for the old service-based releases (`GUARDS_ENDPOINT`, the PII and injection
settings, container variables such as `HF_TOKEN`), they now do nothing. See [MIGRATION.md](MIGRATION.md).

## Scanner settings

| Variable | Default | Meaning |
|---|---|---|
| `GUARDS_SECRET_SCAN` | `<plugin>/vendor/secret-guard-core/scan.sh` | Path of the local scanner. Honoured by the publish guard, the outbound guard and the MCP result guard only; the Bash hook and `sendmessage-guard.sh` always use the vendored copy. Mainly used by tests to simulate a missing or broken scanner. |
| `GUARDS_STATE_DIR` | `~/.local/share/gramatr-guards` | Where the approve-once store and the off switch live (never scanned text). Setting it moves them and the files the MCP tools write (`guards/mcp/guards_tools.py`). |

## Bash output hook (`combined-hook.sh`)

| Variable | Default | Meaning |
|---|---|---|
| `SECRET_MAX_BYTES` | `262144` (256 KB) | Bytes of each stream (stdout, stderr) scanned for secrets. Bytes beyond it are not scanned; a warning is prepended and the remainder is returned unchanged. |
| `SS_LOCAL_TIMEOUT` | per hook: Bash hook 6, outbound guard 4, MCP result guard 8, prompt guard 8, publish guard 15 | Seconds the scanner may run before the hook gives up. Where `timeout` exists, running out of time withholds the output (Bash hook) or denies (guards that deny). macOS has no `timeout`; the hook's own deadline applies instead. Read by `hooks/secret-scan-lib.sh`. |

## Outbound messages (`sendmessage-guard.sh`)

`sendmessage-guard.sh` has no settings of its own. It scans each field (`message`, `summary`, `content`) with the
vendored scanner and redacts what it finds.

## Credential-file guard (`credfile-guard.sh`)

| Variable | Default | Meaning |
|---|---|---|
| `GUARDS_ALLOW_CRED_READ` | `0` | `1` disables the guard. Set it in the environment Claude Code starts from; there is no per-call bypass. |
| `GUARDS_ALLOW_CRED_PATHS` | unset | A colon-separated list of exact absolute file paths the guard lets through, for any class including private keys. The narrow alternative to `GUARDS_ALLOW_CRED_READ=1`. Set it in the environment Claude Code starts from; a variable typed in front of a command does not count. Each entry is compared by realpath (a listed symlink and a read through one both match), applies to `Read`, `Grep path=` and `Bash` alike in every permission mode, and allows only that file: not its siblings, and a directory entry does not allow the files in it. An empty, relative, glob (`* ? [`), backslash or `..` entry is ignored, so a malformed list denies more, never less. Unset changes nothing. `GUARDS_ALLOW_CRED_READ=1` still wins. |
| `GUARDS_CRED_ASK` | `1` | `1`: `.env`, kubeconfig, `.npmrc`/`.pypirc` and terraform state ask the person in `default`, `acceptEdits` and `plan` modes and deny in every other mode. `force`: ask in every mode. `0`: hard deny in every mode. Private keys and credential stores are always hard denies. |
| `GUARDS_CRED_IDENTITY_USE` | `1` | `1`: a credential handed to a tool that only uses it is not treated as a read, so a reader word elsewhere on the same line (a `cat` of another file, a trailing `\| head`) no longer makes the use look like one. The tools and forms are the rows of `guards/hooks/cred-use-registry.tsv` (`age`/`rage` `-i` and `--identity`; `ssh`/`scp`/`sftp` `-i` and `-o IdentityFile=`; `ssh-keygen -f`; `ssh-add KEY`; `openssl` signing flags and `pkey`/`rsa`/`ec -in KEY -pubout`; `kubectl --kubeconfig` and `KUBECONFIG=`; `curl --key`; `docker --config`). Each row is proven by a canary test that runs the real tool against a throwaway credential. Any other mention of the credential on the line still counts, and a forbidden form (`openssl pkey` without `-pubout`, `-text`, `kubectl config view --raw`) is never exempted. `0` restores the old behavior: any reader word plus a sensitive path on the line is a deny. A missing or unparsable registry behaves as `0`. **What it does not protect:** the exemption is about the credential handed to the tool, not what the tool outputs. `age -d -i KEY file` prints the decrypted secret to the transcript (output redaction is what covers that, and it has gaps for bare high-entropy values, see `docs/LIMITS.md`), and `ssh-keygen -p -f KEY` or `ssh-keygen -t … -f KEY` can rewrite or overwrite the key: an integrity risk, not a confidentiality one. |
| `GUARDS_CRED_SNIFF_STRICT` | `0` | `0`: a file that holds a private-key header is read as a key only when it looks like one: a header that starts its line (after blanks and a markdown quote or list prefix), ends its line, is followed by a literal `\n` (a key inside JSON) or by base64 with no space, or a header anywhere plus a line of 40 or more base64 characters standing alone. A document that only names the header in a sentence (a design note, a runbook) reads. `1`: any header makes the file a key, as before. An awk that cannot run treats the file as a key. **Accepted limits:** a header alone on a line inside a code fence is still denied, and a header named mid-sentence followed by a key body that is wrapped to lines shorter than 40 characters is not caught by this sniff (the existing output redaction is the backstop). The same sniff serves the outbound guard. |
| `GUARDS_CRED_HEREDOC_STRIP` | `1` | `1`: the body of a heredoc that only writes data (`cat > file <<EOF`, `cat >> file <<'EOF'`, `tee file <<EOF`) is dropped before the credential-file guard looks for reader words and sensitive paths, so a key path named in text being written is not treated as a read. A heredoc fed to an interpreter or a shell (`python3 - <<EOF`, `bash <<EOF`, `sed`, `awk`), a heredoc on a line with a pipe, an unterminated heredoc and a path on the command line itself all keep being scanned. `0` scans every heredoc body again. A missing `guards/hooks/heredoc-strip.awk` or an awk failure behaves as `0`. |
| `GUARDS_CRED_PREFILTER` | `1` | `1`: in a Bash command the credential-file guard checks the first 60 words in full and later words only if they could name a credential (a path-like word or one with a credential-name stem), up to 300 checked words; past that a command with a reader word asks (default, acceptEdits, plan) or is denied (other modes, or `GUARDS_CRED_ASK=0`) with a reason to split it. `0`: the old loop, a plain check of the first 60 words and nothing after them. A credclass-lib.sh without the prefilter behaves as `0`. |
| `GUARDS_PUBLISH_COMMIT_SCOPE` | `1` | `1`: a `git commit` command is judged on its message and its staged diff, not on unrelated commands chained on the same line. A heredoc that only writes a file (`cat > f <<EOF`, `tee f <<EOF`) is dropped from the command text, because that text is either committed (then the staged diff carries it) or not published at all. Only when nothing on the line can pull that file into the commit: no `git add`, `git stage`, `git update-index` or `git apply`, no `-a`/`--all` and no pathspec. A credential in the `-m` message or in the staged diff still denies or asks. `0` scans the whole command text again. A missing `guards/hooks/heredoc-strip.awk` or an awk failure behaves as `0`. |
| `CREDFILE_SNIFF_MAX_BYTES` | `10485760` (10 MiB) | Bytes of each readable regular file checked for a private-key header. This is what denies an unrelated document that quotes a key header. |

## Publish guard (`publish-guard.sh`)

| Variable | Default | Meaning |
|---|---|---|
| `GUARDS_ALLOW_PUBLISH_SECRETS` | `0` | `1` disables the guard, for a reviewed false positive. |
| `GUARDS_PUBLISH_ASK` | `1` | `1`: an ambiguous match asks the person in `default`, `acceptEdits` and `plan` modes and denies in every other mode. `force`: ask in every mode. `0`: every match is a hard deny. Sure things (a private key, a vendor token format, a value from the session environment) always deny. |
| `GUARDS_PUBLISH_APPROVE` | `1` | `1`: where an ambiguous match is denied because no person can answer (auto, bypassPermissions, dontAsk), the deny names an id and a command the person runs themselves (`! bash <plugin>/bin/guards-approve.sh <id>`) to approve that exact text once. `0`: a plain deny. Not offered for sure things, and not when `GUARDS_PUBLISH_ASK=0`. |
| `GUARDS_DISABLE` | unset | `1` turns EVERY hook off for the whole session (set it in the environment Claude Code starts from). For a switch you can flip mid-session and that turns itself back on, use `guards-switch off [TIME]` instead; see the README. While either is on nothing is scanned, redacted, denied or asked. |
| `GUARDS_OUTBOUND_APPROVE` | `1` | The same approve-once path for `outbound-guard`: where an ambiguous literal in a command that sends text to a remote host (curl, wget, ssh and the like) is denied because no person can answer, the deny names an id and the command the person runs. One approval covers both of the guard's findings for that exact command (the scanner's rules and the parser's own flag). `0`: a plain deny. Not offered for sure things, and not when `GUARDS_OUTBOUND_ASK=0`. |
| `GUARDS_PUBLISH_ARG_HINT` | `1` | `1`: when a `secret-lead-in` match is inside a `--title`/`-t` (gh) or `-m`/`--message` (git commit) argument, the publish-guard block names that argument (flag and number, never the text), suggests the reword and repeats the approve-once command. Message text only: what is matched does not change. `0`: the previous message. |
| `GUARDS_PUBLISH_DENY_LOG` | `1` | `1`: each publish-guard ask or deny is counted in `denies.log` next to `approvals.log` (time, ask/deny/hard, detector rule, argument class `title`/`message`/`title+message`/`none`; no text, key name or value; rotated at 1 MB). `0`: not written. The MCP `check_before_publish` never writes it. |
| `GUARDS_APPROVE_TTL` | `600` | Seconds an approval stays valid after the person runs the approve command. One use only. |
| `GUARDS_APPROVE_DIR` | `$GUARDS_STATE_DIR`, else `~/.local/share/gramatr-guards` | Where the approve-once store (`approvals/`, `pending/`, `approvals.log`) lives. publish-guard refuses an agent command that names the default location or the approve script; a custom location is not recognised by that text check. |
| `PUBLISH_GUARD_MAX_BYTES` | `524288` (512 KB) | Cap per appended file, and for the staged diff. |

## Outbound command guard (`outbound-guard.sh`)

| Variable | Default | Meaning |
|---|---|---|
| `GUARDS_ALLOW_OUTBOUND_SECRETS` | `0` | `1` disables the guard. Set it in the environment Claude Code starts from; typed in front of a command, or exported in the same command, it changes nothing, because the caller is usually an AI agent and the override must be something it cannot type. |
| `GUARDS_OUTBOUND_ASK` | `1` | `1`: an ask-class file (`.env`, kubeconfig, `.npmrc`/`.pypirc`, terraform state), a filtered environment dump or an ambiguous literal asks the person in `default`, `acceptEdits` and `plan` modes and denies in every other mode. `force`: ask in every mode. `0`: deny in every mode. Sure things deny in every mode. |
| `GUARDS_OUTBOUND_SENTINEL_RE` | `SANDBOX_MASKED_[A-Za-z0-9]+` | Extended regular expression for the placeholder Claude Code's sandbox puts where it masks a credential. Matches are removed from the command before it is read. The real format is not verified. |
| `CREDFILE_SNIFF_MAX_BYTES` | `10485760` (10 MiB) | Shared with the credential-file guard: bytes of each file checked for a private-key header. |

The guard also reads `GUARDS_SECRET_SCAN` (the local scanner), described above.

## MCP result guard (`mcp-output-guard.sh`)

| Variable | Default | Meaning |
|---|---|---|
| `GUARDS_MCP_SCAN` | `1` | `0` disables the guard. |
| `GUARDS_MCP_SKIP` | `^mcp__plugin_gramatr_` | Extended regular expression on the tool name. Matching tools are not scanned. The default skips grāmatr's own MCP server, which returns session tokens by design. |
| `MCP_GUARD_MAX_BYTES` | `524288` (512 KB) | A text block larger than this is skipped silently and arrives unredacted. |

## Variables the hooks set for the scanner (rarely set by hand)

The vendored `scan.sh` has its own switches. The hooks set them as needed; they
are listed so you know what a hook is doing.

| Variable | Default in `scan.sh` | Set by the hooks | Meaning |
|---|---|---|---|
| `SECRET_GUARD_ENV_VALUES` | off | `1` in the publish guard, MCP guard and secret-scan library | Exact-match redaction of values of environment variables with secret-looking names. Skips values under 8 characters, placeholders, existing paths, and names ending in `_FILE`, `_PATH`, `_DIR`, `_URL`, `_URI`, `_NAME`, `_ID`, `_TYPE`, `_HOST`, `_PORT`, `_USER`. |
| `SECRET_GUARD_SKIP_GITLEAKS` | off | not set | `1` stops after the built-in passes (gitleaks is not run). Used by the scanner itself for its decoded-base64 pass. |
| `SECRET_GUARD_B64` | on | not set | `0` disables the base64 pass. |
| `SECRET_GUARD_REFERENCE_VALUES` | on | not set | `0` turns off the reference-value exemptions: a value that only points at a credential (a name written in capitals, a Terraform reference, a forwarded keyword argument, a manifest field that names a Secret) is redacted like any other value again. The server's `docs/TRADEOFFS.md` lists the cases and what they give up. |
| `SECRET_GUARD_REDACT_KEY_IDS` | off | not set | `1` also redacts access-key and client IDs, which are not redacted by default. |
| `SECRET_GUARD_FINDINGS_JSON` | unset | a temp file | Where rule IDs (never values) are written. |

## Fixed paths used by the self-heal script

| Path | Purpose |
|---|---|
| `~/.local/bin/gitleaks` | Where a missing gitleaks (patched build, hash-verified) is installed. |
