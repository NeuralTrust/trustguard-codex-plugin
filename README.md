# TrustGuard for Codex

AI firewall for the [OpenAI Codex](https://openai.com/codex) agent. One org
collector, MDM-deployed — every developer is protected without a NeuralTrust
account.

Same model as the [Cursor plugin](https://github.com/NeuralTrust/trustguard-cursor-plugin):
local hooks call `trustguard-codex`, which maps Codex events to TrustGuard
`POST /v1/evaluate` and returns allow / deny.

> Codex **External guardrails** (Prisma AIRS) is a separate OpenAI-partner
> path. This repo implements **lifecycle hooks** (the Cursor-class control).

## Install

### Local / BYO

```bash
make build
make install-local   # copies plugin + wires ~/.codex/hooks.json with absolute paths
```

Then in Codex run `/hooks`, trust the TrustGuard definitions, and write
`~/.trustguard/codex.json`:

```json
{
  "data_url": "https://<trustguard-data-plane>",
  "api_key": "tgk_…",
  "fail_mode": "closed"
}
```

### Enterprise (MDM)

1. Deploy `trustguard-codex` onto developer machines (PATH or
   `~/.trustguard/bin`).
2. Drop a managed config with the org Codex collector key:
   - macOS: `/Library/Application Support/TrustGuard/codex.json`
   - Linux: `/etc/trustguard/codex.json`
   - Windows: `%ProgramData%\TrustGuard\codex.json`
3. Enforce hooks via Codex `requirements.toml` (see
   [`docs/enterprise-requirements.toml`](./docs/enterprise-requirements.toml)):
   - `[features] hooks = true`
   - `allow_managed_hooks_only = true`
   - `managed_dir` pointing at the installed bootstrap scripts

Developers cannot disable managed hooks from `/hooks`.

## Event → evaluation mapping

| Codex event | TrustGuard protocol | Direction | Notes |
|---|---|---|---|
| `UserPromptSubmit` | `llm` | input | Block with `decision: "block"` |
| `PreToolUse` (`Bash` / `apply_patch`) | `all` | input | Deny with `permissionDecision: "deny"`. Gate `ask` and DLP `transform` needing approval are denied with an "approval is required" reason (Codex does not honour `permissionDecision:"ask"`) |
| `PreToolUse` (MCP / other tools) | `mcp` tools/call | input | Same deny / ask-as-deny shape |
| `PostToolUse` | `mcp` result | output | Detector `block` replaces the tool result; gate `ask` is ignored |

`attributes.user.email` is the account email from hook `user_email` when
present, else the ChatGPT email in `~/.codex/auth.json` (`tokens.id_token` /
`email` claim). `consumer_id` is only sent when set via
`TRUSTGUARD_CONSUMER_ID` or `consumer_id` in config; otherwise it is omitted.

## Repository layout

| Path | Role |
|---|---|
| [`trustguard/`](./trustguard/) | Codex plugin (hooks, bootstraps, skill, logo) |
| [`cli/`](./cli/) | `trustguard-codex` binary (Go, stdlib-only) |
| [`.github/workflows/`](./.github/workflows/) | CI + the release state machine that pins and publishes the platform binaries |
| [`scripts/`](./scripts/) | Release plumbing (`release.py`, `build-dist.sh`) and local hook install |
| [`docs/`](./docs/) | Enterprise `requirements.toml` example |

```bash
make build          # ./bin/trustguard-codex
make test           # go test -race ./cli/
make install-local  # plugin + ~/.codex/hooks.json
make dist VERSION=0.1.0
```

## Releasing the binary

`main` requires a pull request, so the **Release** workflow never writes to it.
On every push it compares the version pinned in the repo with the `v*` tags and
picks one of two actions:

| State of `main` | Action |
|---|---|
| Pinned version is already tagged | **prepare** — bump the patch, build, pin the new checksums and push the `release/vX.Y.Z` branch |
| Pinned version has no tag | **publish** — rebuild, verify the pins still match, tag and publish the GitHub Release |

Shipping is therefore: merge your work, open the release pull request from the
link the run summary leaves (Actions cannot open it — the org forbids that —
but an already-open one keeps refreshing itself), then approve and merge it.
Bump the minor or major by hand in `plugin.json` and the workflow pins that
version instead of a patch.

The publish job rebuilds rather than trusting what the pull request measured,
and fails if any hash moved — the released assets always match the checksums
the bootstraps verify. That reproducibility relies on the exact `GO_VERSION`
pinned in the workflow; raise it together with the `go` directive in `go.mod`.

Manual run: **Actions → Release → Run workflow**.

## Verify

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"thr_1"}' \
  | ./bin/trustguard-codex hook
```

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
