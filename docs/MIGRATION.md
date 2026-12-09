# Migrating from the service-based releases (0.2.x) to 0.3.0

0.3.0 is a breaking change. The plugin is now a secrets catcher only. It runs the scanner
it carries (`guards/vendor/secret-guard-core/scan.sh`, with the patched gitleaks that
self-heal installs and hash-verifies) on your machine. It needs no service, no Docker, no
GPU and no model token, and no hook opens a network connection to scan.

## What was removed

- PII notes and prompt-injection warnings. Nothing in the plugin checks for either now.
- The guards-unified service as a dependency: the `POST /v1/scan` and `/v1/scan/secret`
  calls, the compose stack (`guards/docker/`), the Watchtower updater, and everything
  self-heal did to start, update or reconcile a container.
- The degraded-service note and the connection breaker.
- The vendored Dockerfile and `server.py` that built the scan image.

Secret detection is unchanged in what it catches: the same scanner, the same rules, the
same fail-closed behaviour on secret paths.

## What to delete from your settings

These variables are no longer read. Leaving them set does no harm, but they do nothing.

| Variable | Was |
|---|---|
| `GUARDS_ENDPOINT`, `SS_SERVICE_TIMEOUT`, `SS_ENV_TIMEOUT` | Where to find the service, and its timeouts |
| `GUARDS_FAST_BASH`, `FLAG_MAX_BYTES`, `FLAG_BUDGET`, `SCAN_MAX_BYTES` | The service-based scan path |
| `PII_GUARD_MODE`, `GUARDS_PII_IGNORE_ENTITIES`, `GUARDS_PII_NOTE_ONCE` | PII notes |
| `INJECTION_MIN_SCORE` | Prompt-injection warnings |
| `GUARDS_DEGRADED_NOTE`, `GUARDS_BREAKER_SECS` | The degraded-service note and breaker |
| `HF_TOKEN`, `PII_ENTITIES`, `PII_MIN_SCORE`, `PII_IGNORE_NAMES` (container variables) | The service's models |

Still read: `SECRET_MAX_BYTES`, `SS_LOCAL_TIMEOUT`, `GUARDS_SECRET_SCAN`, every `GUARDS_ALLOW_*`,
`GUARDS_CRED_*`, `GUARDS_PUBLISH_*`, `GUARDS_OUTBOUND_*`, `GUARDS_MCP_*`, `GUARDS_STATE_DIR` and
`GUARDS_DISABLE`. See [CONFIGURATION.md](CONFIGURATION.md).

## What to clean up on your machine

Updating the plugin does not stop what an older version started. If you used the container:

```
docker compose -f <old plugin cache>/guards/docker/docker-compose.yml down
docker ps -a --filter publish=8700          # a leftover guards-unified container, if any: docker rm -f <id>
docker ps -a --filter ancestor=nickfedor/watchtower:1.23.1   # likewise for Watchtower
rm -f ~/.config/gramatr-guards/injection-guard.env
rm -rf ~/.local/share/gramatr-guards/metrics
```

The plugin no longer touches the container or those paths, so none of this is required for it
to work; it only frees the memory, port 8700 and disk the container used. The image can be
removed with `docker image rm ghcr.io/gramatr/guards-unified:cpu`.

## What changes in behaviour

- Requirements are `bash` and `jq`. `curl` is only used to download gitleaks. `docker` is not
  needed.
- A clean scan says nothing about PII or prompt injection. If you relied on those notes, they
  are gone from this plugin.
- Large Bash output is scanned locally. The service used to make the large-output path fast.
  About 190 KB takes roughly 1.4 s on Linux with bash 5, and much longer under macOS system
  bash 3.2 (the scan now runs in the C locale to reduce that), where the hook's own 10 s deadline can be reached and the output withheld. See
  [LIMITS.md](LIMITS.md).
- The MCP tools are unchanged except that `guards_status()` no longer reports a service.
