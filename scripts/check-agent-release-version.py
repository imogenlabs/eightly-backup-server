#!/usr/bin/env python3
"""On a build host, prove the agent reports the release workflow's version stamp.

Usage: python3 scripts/check-agent-release-version.py VERSION
"""

import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


def main():
    if len(sys.argv) != 2 or not re.fullmatch(
        r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", sys.argv[1]
    ):
        sys.exit("usage: check-agent-release-version.py VERSION (semantic version)")
    version = sys.argv[1]
    root = Path(__file__).resolve().parent.parent
    workflow = (root / ".github/workflows/release.yml").read_text()
    agent_step = workflow.split("- name: Build agent binaries (cross-platform)", 1)[1]
    agent_step = agent_step.split("- name:", 1)[0]
    flags = re.findall(r'go build -ldflags "([^"]+)"', agent_step)
    if len(flags) != 1:
        sys.exit("expected exactly one agent release -ldflags argument")
    flags = flags[0].replace("${V}", version)
    if "$" in flags:
        sys.exit("unresolved variable in agent release flags")
    # Build natively so this host can execute the result; keep the release's
    # CGO setting and exact linker flags. All output lives in a temporary dir.
    env = dict(os.environ, CGO_ENABLED="0")
    for name in ("GOOS", "GOARCH"):
        env.pop(name, None)
    with tempfile.TemporaryDirectory(prefix="ebs-agent-release-") as directory:
        binary = Path(directory) / "ebs-agent"
        command = ["go", "build", "-ldflags", flags, "-o", str(binary), "./cmd/ebs-agent/"]
        print(shlex.join(command), flush=True)
        subprocess.run(command, cwd=root, env=env, check=True)
        for option in ("version", "--version"):
            result = subprocess.run([str(binary), option], check=True, capture_output=True, text=True)
            print(f"ebs-agent {option} -> {result.stdout.strip()}", flush=True)
            if result.stdout != f"ebs-agent {version}\n" or result.stderr:
                sys.exit("agent version output does not match the release stamp")


if __name__ == "__main__":
    main()
