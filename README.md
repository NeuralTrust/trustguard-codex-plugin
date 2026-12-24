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

The hooks also run from any working directory when you publish the
`trustguard/` folder in your own Codex marketplace and install it with
`codex plugin add`.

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
   - `allow_managed_hooks_only = true`, above the first table
   - `[features] hooks = true`
   - `managed_dir` and one `command` per event pointing at the installed
     bootstrap scripts, with quotes around a path that has spaces
   - `onFailure = "block"` (Codex 0.173.0 and later): a hook that does not
     finish stops the prompt or tool call. Remove it if developers must keep
     working when the hook cannot run

Developers cannot disable managed hooks from `/hooks`.

### With the TrustSensor endpoint agent

Where the TrustSensor endpoint agent runs, the hook evaluates through its
local broker (`/var/run/trustsensor/broker.sock` on macOS,
`/run/trustsensor/broker.sock` on Linux, `\\.\pipe\TrustSensor.Broker` on
Windows) before anything else. The agent authenticates the device to
TrustGuard and states who ran the hook (the MDM email of the OS account), so
the device needs no `tgk_…` key. The broker evaluates in the team's Codex
integration, the one a `tgk_…` key would belong to.

| The broker | The hook |
|---|---|
| Serves Codex | Uses TrustGuard's answer; a TrustGuard error applies `fail_mode` |
| Is absent, or answers `not_configured` | Evaluates with `api_key` as before; without one, allows |
| Answers `unavailable` | Applies `fail_mode` (it does not fall back to the key) |

The hook uses the socket only if root owns it and its directory; on Windows,
only a pipe the system owns. It never sends its `api_key` to the broker.
`"broker": "off"` (or `TRUSTGUARD_BROKER=off`) always uses the key. A
`broker` setting in the managed file locks it, as `api_key` does. Agent
side: TrustSensor `docs/broker.md`.

## Event → evaluation mapping

| Codex event | TrustGuard protocol | Direction | Notes |
|---|---|---|---|
| `UserPromptSubmit` | `llm` | input | Block with `decision: "block"` |
| `PreToolUse` (`Bash` / `apply_patch`) | `all` | input | Deny with `permissionDecision: "deny"`. Gate `ask` collapses to allow + context (Codex does not honour `permissionDecision:"ask"`) |
| `PreToolUse` (MCP / other tools) | `mcp` tools/call | input | Same deny / ask-as-context shape |
| `PostToolUse` | `mcp` result | output | Detector `block` replaces the tool result; gate `ask` is ignored |

`attributes.user.email` is the account email from hook `user_email` when
present, else the ChatGPT email in `~/.codex/auth.json` (`tokens.id_token` /
`email` claim). `consumer_id` is only sent when set via
`TRUSTGUARD_CONSUMER_ID` or `consumer_id` in config; otherwise it is omitted.

`attributes.model` is the session's model as TrustGuard compares it with a
Control's **Model** scope: `name`, plus `provider: "openai"` for OpenAI model
names. Codex does not tell hooks the provider, so any other name is sent
without one.

`attributes.codex` carries the hook event's own fields, `agent_id` and
`agent_type` of a subagent included. It leaves out the paths of local
transcripts and the content (`prompt`, `tool_input`, `tool_response`), which
travels only in the payload. The plugin adds two:

| Attribute | Value |
|---|---|
| `plugin_version` | Version of the `trustguard-codex` binary |
| `ci` | `"true"` when the `CI` environment variable is true; omitted otherwise |

### When a masking rule matches

A `transform` verdict carries the masked content, and the original is never forwarded:

| Surface | Result |
|---|---|
| Prompt | Blocked (Codex cannot rewrite a prompt) |
| Tool call | MCP and file tools: masked input applied (`updatedInput`); shell commands: denied. Denied too if TrustGuard returns no usable masked content |
| Tool result | Withheld and flagged as untrusted (Codex cannot replace a result with masked text) |

`transform_action` (`TRUSTGUARD_TRANSFORM_ACTION`) is accepted in config and ignored: a mask is applied where Codex supports it and denied otherwise.

### Failed tools

`PostToolUse` does not say whether the tool failed, so TrustGuard cannot tell a
failed call from one that worked. Checked with Codex CLI 0.179.0:

| Tool | When it fails |
|---|---|
| `Bash` | `PostToolUse` runs with the output only, without the exit code: `true` and `false` look the same |
| `apply_patch`, MCP | `PostToolUse` does not run, which also happens when the call is blocked |

Codex has no event for a failed tool. The session transcript records exit codes,
but the plugin does not read it: Codex documents its format as not stable, and
an ephemeral session has none.

### What Codex is told

| TrustGuard answers | The person and the model see |
|---|---|
| `block` | `TrustGuard blocked this action: <reason>`, with the reason TrustGuard gives (`evidence.public_reason` of the finding that decided), or `TrustGuard blocked this action` when it gives none. On a tool result, `TrustGuard blocked this tool result: <reason>`, that the call was already made, and an instruction to treat the result as untrusted |
| `ask` | `TrustGuard needs your approval: <reason>`, or `A TrustGuard policy needs your approval to continue.` when it gives none, on prompts and tool calls. Nothing on a tool result |
| `transform` | That sensitive data was detected, and by which control or detector. On a tool call that runs with the masked input, only the person sees it. On a tool result, also the instruction to treat it as untrusted |
| `report` (Monitor) | The model sees nothing. The person sees a warning on prompts and tool calls, unless `"report_notice": false` |
| `allow` | Nothing |

A blocked prompt never reaches the model, whether `block` or `transform`
blocked it, so only the person sees the text.

The reason is kept to one printable line of at most 1 KiB. A
TrustGuard that does not send `evidence.public_reason` yet gets the texts without
a reason.

`report_notice` (`true` by default) is set in `codex.json`.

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
make test           # go test -race ./cli/ + bootstrap and release tests
make test-codex     # installs the plugin in the Codex on the PATH
make install-local  # plugin + ~/.codex/hooks.json
make dist VERSION=0.1.0
```

## Branching strategy

Start each change from `main` and open your pull request against `main`.
Do not branch from `dev` or target it with a pull request.

After an eligible merge to `main`, the [Dev release workflow](.github/workflows/dev-release.yml)
publishes a prerelease and moves `dev` to the verified build's commit.
Use `dev` to test the build. The next update can discard changes made only
on that branch.

## Releasing the binary

`main` requires a pull request, so the **Release** workflow never writes to it.
On every push it compares the version pinned in the repo with the `v*` tags and
picks one of two actions:

| State of `main` | Action |
|---|---|
| Pinned version is already tagged | **prepare** — bump the patch, build, pin the new checksums and push the `release/vX.Y.Z` branch |
| Pinned version has no tag | **publish** — rebuild, verify the pins still match, tag and publish the GitHub Release |

GitHub Actions cannot open pull requests in this organization. To ship a
stable release, use the link in the **Release** run summary to open a
separate PR from `release/vX.Y.Z` into `main`. If one is already open, the
workflow refreshes it automatically. Review any changes since your Dev test,
then merge the release PR after approval to publish the stable build.

Bump the minor or major by hand in `plugin.json` and the workflow pins that
version instead of a patch.

The publish job rebuilds rather than trusting what the pull request measured,
and fails if any hash moved — the released assets always match the checksums
the bootstraps verify. That reproducibility relies on the exact `GO_VERSION`
pinned in the workflow; raise it together with the `go` directive in `go.mod`.

Manual run: **Actions → Release → Run workflow**.

## Signed Dev builds

The [Dev release workflow](.github/workflows/dev-release.yml) tests eligible
pushes to `main` and publishes `vX.Y.Z-dev.N` prereleases. It skips stable
release merges and pushes that change only Markdown, docs or GitHub config.
For another build, run **Actions → Dev release → Run workflow** on `main`.
If a stable release is waiting for its tag, finish that release first.

Each candidate commit contains the version and bootstrap pins for its six
binaries. The workflow signs `SHA256SUMS`, publishes the prerelease with
Latest disabled and checks the uploaded files before moving `dev`. The
stable workflow ignores Dev tags. Use the tag pointing at the current
`dev` commit to select a build. Sorting releases by date can pick a build
that failed verification or lost a race with a newer push.

Download the assets into a clean directory. With a trusted copy of
[the Dev public key](docs/dev-signing.pub) pinned independently, run

```sh
openssl dgst -sha256 -verify /path/to/dev-signing.pub -signature SHA256SUMS.sig SHA256SUMS &&
  shasum -a 256 -c SHA256SUMS
```

Check the version and commit in the verified `*_build.json` against the
selected tag and `dev` commit. The `source` field identifies the original
`main` commit. The optional `*_darwin-hooks.json` runs the managed binary at
`/Library/Application Support/TrustGuard/bin/trustguard-codex`. Avoid
registering the same hooks through both system and plugin settings.

Maintainers should restrict the `dev-release` environment to the `main`
branch and store the matching PEM private key as `DEV_SIGNING_KEY` there.
To rotate keys, pause the workflow, distribute the replacement public key
to consumers, update the checked-in public key and environment secret,
then resume with a manual build. Retain the previous public key for rollback.

If an upload fails, keep the previous verified build selected and rerun
from current `main`. A pushed tag reserves its number even if publication
failed. To pause updates, disable **Dev release** and pin consumers to a
previously verified tag and commit. No stable release is needed for rollback.

## Verify

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"thr_1"}' \
  | ./bin/trustguard-codex hook
```

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
