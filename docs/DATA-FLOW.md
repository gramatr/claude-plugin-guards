# What the guards read, send, keep and download

For someone deciding whether to install the guards: what leaves your machine, what is
kept, and what is downloaded. Each statement names the file it comes from. Checked on
2026-12-08 by reading the plugin code, not by capturing traffic (see
[What was checked and what was not](#what-was-checked-and-what-was-not)).

**Short answer.** The text the hooks scan never leaves your machine. Every hook and the MCP
`scan` tool run the bundled scanner (`guards/vendor/secret-guard-core/scan.sh`) locally. There
is no service to talk to. The only network use left in the plugin happens at session start:
a download of gitleaks (when it is not installed) and a check whether the plugin is out of
date. Neither sends any of your text.

If you still have settings from the older service-based releases (`GUARDS_ENDPOINT`, the
PII and injection variables), see [MIGRATION.md](MIGRATION.md). They now do nothing.

## What reaches the internet

All of it is in `guards/bin/guards-selfheal.sh`, which runs at SessionStart.

| Destination | When | What goes out | Notes |
|---|---|---|---|
| `github.com`, a Git ref lookup of `gramatr/claude-plugin-guards` (`git ls-remote`, 5 second limit) | Every session start | An ordinary Git request, to tell you if the installed plugin is behind `main`. None of your text. | If it fails, nothing happens. |
| `github.com` releases of `gramatr/guards-unified`, the patched gitleaks (`gitleaks-patched_<version>_<os>_<arch>.tar.gz`) | Only when `gitleaks` is not on `PATH` | A file download. The binary is checked against SHA-256 values carried in this repository (`guards/vendor/secret-guard-core/gitleaks-assets.sha256`) and is not installed if the hash differs. | Installs to `~/.local/bin/gitleaks`. The base URL can be changed with `GUARDS_GITLEAKS_ASSETS_URL`. |
| `github.com` releases of `gitleaks/gitleaks`, the upstream binary and its checksum file | Only when `gitleaks` is not on `PATH` and the patched build could not be installed | A file download, with a warning that the upstream build bundles Go modules with known vulnerabilities. | The upstream archive is checked against the checksum file served beside it. |

If you install gitleaks yourself, the second and third rows never run.

## What each hook reads and sends

No hook opens a network connection when it scans. The scan is a local `scan.sh` call.

| Hook | Runs | Reads | Sends |
|---|---|---|---|
| credfile-guard | Before `Read`, `Grep`, `Bash` | The tool's input; the first bytes of a readable file, to look for a private-key header (up to `CREDFILE_SNIFF_MAX_BYTES`, 10 MiB) | Nothing |
| publish-guard | Before `Bash` commands that publish (`gh`, `git commit`, ...) | The command, files the command names, the staged diff | Nothing |
| outbound-guard | Before `Bash` commands that run `curl`, `wget`, `ssh` and similar | The command text | Nothing |
| sendmessage-guard | Before `SendMessage` | The `message`, `summary` and `content` fields | Nothing |
| combined-hook | After `Bash` | The command's output (stdout and stderr, up to 256 KB each) | Nothing |
| mcp-output-guard | After an MCP tool call | The tool's result text | Nothing |
| userpromptsubmit-guard | When you submit a prompt | Your prompt | Nothing. It adds a note; it never blocks. |
| MCP server (`scan` and the other tools) | When the agent calls it | What the tool is given | Nothing |
| self-heal | At session start | The plugin cache, `PATH`, the Git ref of this plugin | See the table above |

The hooks pass the text to the scanner on the same machine, and what is redacted is the text
Claude Code then sees. The hook's own source is `guards/hooks/<name>.sh`.

## What the plugin keeps

- **Files under `$GUARDS_STATE_DIR`** (default `~/.local/share/gramatr-guards`): reports you
  ask for with `report_false_positive`, text written by `prepare_publication`, the
  approve-once store and the off-switch flag. See [CONFIGURATION.md](CONFIGURATION.md).
  `prepare_publication` writes the redacted text only when a scan finds something.
- **Nothing else.** There is no metrics log and no service log, because there is no service.

## What was checked and what was not

**Checked**
1. **The code.** `guards/bin/guards-selfheal.sh` is the only script in the plugin that calls
   `curl` or `git ls-remote`. The hooks call `scan.sh` and local tools (`jq`, `git`,
   `gitleaks`) only.
2. **The MCP server** (`guards/mcp/server.py`, `guards/mcp/guards_tools.py`) calls the same
   local `scan.sh` and reads local files; it does not import a network client.

**Not verified, so not claimed**
- That nothing else leaves the machine. This page comes from reading the code. It is not a
  packet capture.
- Anything the tools you run (`git`, `gh`, `curl`) do on their own. The guards only look at
  the commands you give them.
- Anything about a host where a proxy, a hook from another plugin or a different
  `GUARDS_GITLEAKS_ASSETS_URL` is configured.

**To check it yourself**, start a session on a machine with `gitleaks` installed, under a
packet capture or with no route out, and look at what leaves. You should see only the Git
ref lookup.

Related: [HOOKS.md](HOOKS.md), [CONFIGURATION.md](CONFIGURATION.md), [MIGRATION.md](MIGRATION.md).
