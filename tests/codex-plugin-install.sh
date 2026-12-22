#!/bin/sh
# Installs the plugin in the Codex CLI on the PATH, in a throwaway HOME, and
# checks that its hook runs and is obeyed from a folder that is not the plugin's.
# The fake binary blocks the prompt, so no model or account is needed.
set -eu

ROOT=$(cd -- "$(dirname "$0")/.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/trustguard codex.XXXXXX")
trap 'rm -rf "$TEST_ROOT"' EXIT HUP INT TERM

export HOME="$TEST_ROOT/home"
export CODEX_HOME="$HOME/.codex"
export TRUSTGUARD_CODEX_BIN_DIR="$TEST_ROOT/bin"
export PATH="$TRUSTGUARD_CODEX_BIN_DIR:$PATH"
MARKET="$TEST_ROOT/market"
WORK="$TEST_ROOT/work"
CALLS="$TEST_ROOT/calls"
mkdir -p "$CODEX_HOME" "$TRUSTGUARD_CODEX_BIN_DIR" "$MARKET/.agents/plugins" "$MARKET/plugins" "$WORK"

cat >"$TRUSTGUARD_CODEX_BIN_DIR/trustguard-codex" <<EOF
#!/bin/sh
IFS= read -r event || :
printf '%s\n' "\$event" >>"$CALLS"
case "\$event" in
    *'"hook_event_name":"UserPromptSubmit"'*) printf '{"decision":"block","reason":"blocked by the test"}\n' ;;
    *) printf '{}\n' ;;
esac
EOF
chmod 0755 "$TRUSTGUARD_CODEX_BIN_DIR/trustguard-codex"

cp -R "$ROOT/trustguard" "$MARKET/plugins/trustguard"
cat >"$MARKET/.agents/plugins/marketplace.json" <<'EOF'
{
  "name": "trustguard-test",
  "interface": {"displayName": "TrustGuard test"},
  "plugins": [{
    "name": "trustguard",
    "source": {"source": "local", "path": "./plugins/trustguard"},
    "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
    "category": "Security"
  }]
}
EOF
cat >"$CODEX_HOME/config.toml" <<'EOF'
model = "gpt-5.4"
model_provider = "none"
check_for_update_on_startup = false

[model_providers.none]
name = "none"
base_url = "http://127.0.0.1:9/v1"
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0

[analytics]
enabled = false
EOF

codex --version
codex plugin marketplace add "$MARKET"
codex plugin add trustguard@trustguard-test

cd "$WORK"
codex exec --skip-git-repo-check --dangerously-bypass-hook-trust "hello" </dev/null >"$TEST_ROOT/output" 2>&1 &
codex_pid=$!
tries=0
while kill -0 "$codex_pid" 2>/dev/null && [ "$tries" -lt 30 ]; do
    sleep 1
    tries=$((tries + 1))
done
kill "$codex_pid" 2>/dev/null || :
output=$(cat "$TEST_ROOT/output")

if ! grep -q '"hook_event_name":"UserPromptSubmit"' "$CALLS" 2>/dev/null; then
    printf '%s\nFAIL: the installed plugin did not run its hook\n' "$output" >&2
    exit 1
fi
case "$output" in
    *"UserPromptSubmit Blocked"*) ;;
    *)
        printf '%s\nFAIL: Codex did not block the prompt\n' "$output" >&2
        exit 1
        ;;
esac
printf 'codex plugin install test passed\n'
