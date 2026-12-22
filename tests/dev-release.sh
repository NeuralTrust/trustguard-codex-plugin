#!/bin/sh
# Exercise both release planners and the macOS payload in an isolated repository.
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir "$root/cli"
cp cli/main.go "$root/cli"
cp -R scripts trustguard "$root/"
cd "$root"
git init -q
git config user.name test
git config user.email test@example.invalid
git config commit.gpgsign false
git config tag.gpgsign false

expect_version() {
    version=$(python3 scripts/dev-release.py plan "$1")
    if [ "$version" != "$2" ]; then
        echo "expected '$2' for $1, got '$version'" >&2
        exit 1
    fi
}
python3 scripts/release.py set-version 1.2.3
git add .
git commit -qm stable
# A stable merge is skipped both before and after the Release job tags it.
expect_version push ''
expect_version workflow_dispatch ''
git tag v1.2.3
expect_version push ''
expect_version workflow_dispatch 1.2.4-dev.1

git commit -q --allow-empty -m feature
expect_version push 1.2.4-dev.1
git tag v1.2.4-dev.1
expect_version push 1.2.4-dev.2
git tag v1.2.4-dev.10
git tag v1.2.4-dev.invalid
git tag v1.2.3-dev.99
expect_version push 1.2.4-dev.11
test "$(python3 scripts/release.py plan)" = "$(printf 'mode=prepare\nversion=1.2.4')"

python3 scripts/release.py set-version 1.2.4-dev.11
git commit -qam candidate
mkdir dist
touch dist/SHA256SUMS
python3 scripts/dev-release.py package
python3 - <<'PY'
import hashlib
import json
import subprocess
from pathlib import Path

dist = Path("dist")
checksums = (dist / "SHA256SUMS").read_text().splitlines()
assert len(checksums) == 2
for line in checksums:
    digest, filename = line.split()
    assert hashlib.sha256((dist / filename).read_bytes()).hexdigest() == digest

def sha(ref):
    return subprocess.check_output(["git", "rev-parse", ref], text=True).strip()

assert json.loads((dist / "trustguard-codex_1.2.4-dev.11_build.json").read_text()) == {
    "version": "1.2.4-dev.11", "source": sha("HEAD^"), "commit": sha("HEAD")
}
hooks = json.loads((dist / "trustguard-codex_1.2.4-dev.11_darwin-hooks.json").read_text())["hooks"]
assert set(hooks) == {"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"}
for groups in hooks.values():
    [group] = groups
    [hook] = group["hooks"]
    assert hook["command"] == '"/Library/Application Support/TrustGuard/bin/trustguard-codex" hook'
    assert "commandWindows" not in hook
PY
echo "Dev release tests passed"
