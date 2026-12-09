# gramatr-guards

A Claude Code plugin marketplace with one plugin, **guards**: a secrets catcher
for Claude Code sessions.

- Secrets in Bash output, MCP results and outgoing agent-to-agent messages are
  redacted.
- Reads of credential files are denied before any content exists.
- A commit, pull request, issue or comment that carries a credential is blocked,
  and the block names the matching line with the value redacted.
- A command that would send a credential file, the whole environment or a literal
  credential to a remote host is blocked.

Every check runs the scanner bundled with the plugin
(`guards/vendor/secret-guard-core/scan.sh`, with a patched gitleaks that the plugin
installs and verifies), on your machine. There is no service to run, no Docker, no GPU
and no model token, and the hooks open no network connection. The plugin checks for
secrets only: it does not check for personal data (PII) or prompt injection.

**One hard rule.** The control is "no secrets", and it is fast, synchronous and
strict. Read [`docs/LIMITS.md`](docs/LIMITS.md) before relying on this.

Upgrading from 0.2.x: this is a breaking change (planned as 0.3.0). See
[`docs/MIGRATION.md`](docs/MIGRATION.md) for what was removed and what to delete from
your settings.

## Install

In Claude Code 2.1.275 or later, one step:

```
/plugin install guards --marketplace gramatr/claude-plugin-guards
```

Or in two steps, from a terminal:

```
claude plugin marketplace add gramatr/claude-plugin-guards
claude plugin install guards
```

Then restart Claude Code (or run `/reload-plugins`). Updates: `/plugin`, then
`/reload-plugins`. Plugin installs track `main` and are identified by commit.

Requirements: `bash` and `jq`. `gitleaks` is installed for you at session start
(hash-verified) when it is missing. Details, the eight hooks and what each does when
the scanner cannot run are in [`guards/README.md`](guards/README.md) and
[`docs/HOOKS.md`](docs/HOOKS.md).

## Documentation

| Doc | What it covers |
|---|---|
| [`guards/README.md`](guards/README.md) | The full plugin guide: install, each hook, configuration |
| [`docs/AGENTS-GUIDE.md`](docs/AGENTS-GUIDE.md) | One page for coding agents and for people who write CLAUDE.md or AGENTS.md |
| [`docs/HOOKS.md`](docs/HOOKS.md) | Per-hook matcher, timeout and failure modes |
| [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) | Every environment variable the plugin reads |
| [`docs/MIGRATION.md`](docs/MIGRATION.md) | Upgrading from the service-based 0.2.x releases |
| [`docs/LIMITS.md`](docs/LIMITS.md) | What the guards do not catch |
| [`docs/TRADEOFFS.md`](docs/TRADEOFFS.md) | Where the guards were tightened or loosened, and why |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability privately |

## Versions

This plugin and guards-unified are one product in two packages. They carry the same
version and the same tag (`vX.Y.Z`), in the `VERSION` file here. The changelog covers
both and lives in guards-unified:
[CHANGELOG.md](https://github.com/gramatr/guards-unified/blob/main/CHANGELOG.md).
Releases of the service are on its
[releases page](https://github.com/gramatr/guards-unified/releases).

## License

MIT, see [`LICENSE`](LICENSE). The vendored scanner files carry their own header
comments, and their origin is described in [`NOTICE`](NOTICE).
