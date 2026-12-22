"""Plan a Dev build and package the macOS hooks alongside the release binaries."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def plan(manual: bool) -> None:
    # The stable workflow may already have tagged the release by the time we run.
    tags_at_head = git("tag", "--points-at", "HEAD").splitlines()
    if not manual and any(re.fullmatch(r"v\d+\.\d+\.\d+", tag) for tag in tags_at_head):
        return
    stable = subprocess.check_output(["python3", "scripts/release.py", "plan"], text=True)
    fields = dict(line.split("=", 1) for line in stable.splitlines())
    if fields["mode"] == "publish":
        return
    base = fields["version"]
    if fields["mode"] != "prepare" or not re.fullmatch(r"\d+\.\d+\.\d+", base):
        raise SystemExit("unexpected stable release plan")
    prefix = f"v{base}-dev."
    tags = git("tag", "--list", prefix + "*").splitlines()
    numbers = [int(tag[len(prefix):]) for tag in tags if tag[len(prefix):].isdigit()]
    print(f"{base}-dev.{max(numbers, default=0) + 1}")


def package() -> None:
    version = json.loads(Path("trustguard/.codex-plugin/plugin.json").read_text())["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+-dev\.\d+", version):
        raise SystemExit("expected a Dev version")

    # Keep the event definitions from the tagged plugin. The managed Mac runs
    # the verified binary directly, independent of PATH and local bootstraps.
    hooks = json.loads(Path("trustguard/hooks/hooks.json").read_text())
    bootstrap = 'sh "${PLUGIN_ROOT}/hooks/trustguard-hook.sh"'
    for groups in hooks["hooks"].values():
        for group in groups:
            for handler in group["hooks"]:
                if handler["type"] != "command" or handler["command"] != bootstrap:
                    raise SystemExit("review the changed hook command before packaging it")
                handler.pop("commandWindows", None)
                handler["command"] = '"/Library/Application Support/TrustGuard/bin/trustguard-codex" hook'

    provenance = {"version": version, "source": git("rev-parse", "HEAD^"), "commit": git("rev-parse", "HEAD")}
    with Path("dist/SHA256SUMS").open("a") as sums:
        for name, data in [("darwin-hooks", hooks), ("build", provenance)]:
            path = Path(f"dist/trustguard-codex_{version}_{name}.json")
            path.write_text(json.dumps(data, indent=2) + "\n")
            print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, sep="  ", file=sums)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan").add_argument("event", choices=["push", "workflow_dispatch"])
    commands.add_parser("package")
    args = parser.parse_args()
    if args.command == "plan":
        plan(args.event == "workflow_dispatch")
    else:
        package()
