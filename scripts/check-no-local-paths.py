#!/usr/bin/env python3
"""Fail when a CI or compliance script points at one developer machine's disk.

EOS-2470. The compliance scripts defaulted TMPDIR to /Volumes/Data/tmp,
a path that exists only on the coordinator's Mac. The Linux runners leave
TMPDIR unset, so every Evidence binder run from v0.1.2 to v0.1.6 died at
"No such file or directory" and nobody read the red run.

Scans the shell, Python and workflow files under compliance/, scripts/ and
.github/ for /Volumes/ or /Users/ outside comments. Markdown is skipped: a doc
may say what to export on a Mac.

Exit codes, as elsewhere in this repo: 0 clean, 1 found one, 2 examined nothing
(CANNOT CHECK, which is not the same as clean).

    check-no-local-paths.py [repo-root]
    check-no-local-paths.py --self-test
"""
import pathlib
import re
import sys
import tempfile

DIRS = ("compliance", "scripts", ".github")
SUFFIXES = {".sh", ".bash", ".py", ".yml", ".yaml"}
LOCAL = re.compile(r"/(?:Volumes|Users)/")
SELF = pathlib.Path(__file__).name


def code_part(line):
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    return re.split(r"\s#\s", line, maxsplit=1)[0]


def scan(root):
    examined, found = 0, []
    for d in DIRS:
        base = root / d
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix not in SUFFIXES or path.name == SELF:
                continue
            examined += 1
            for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                if LOCAL.search(code_part(line)):
                    found.append(f"{path.relative_to(root)}:{n}: {line.strip()}")
    return examined, found


def main(root):
    examined, found = scan(root)
    if examined == 0:
        print(f"CANNOT CHECK: no scripts found under {', '.join(DIRS)} in {root}")
        return 2
    for f in found:
        print(f"machine-specific path: {f}")
    if found:
        print(f"{len(found)} line(s) point at one machine's disk; use $RUNNER_TEMP, /tmp or the tool's own default")
        return 1
    print(f"no machine-specific paths in {examined} script(s)")
    return 0


def self_test():
    cases = [
        ('export TMPDIR="${TMPDIR:-/Volumes/Data/tmp}"\n', 1),
        ('cd /Users/someone/repo\n', 1),
        ('export TMPDIR="${TMPDIR:-${RUNNER_TEMP:-/tmp}}"\n', 0),
        ('# was /Volumes/Data/tmp before EOS-2470\n', 0),
        ('echo ok  # not /Volumes/Data\n', 0),
    ]
    failures = 0
    for body, want in cases:
        with tempfile.TemporaryDirectory() as t:
            root = pathlib.Path(t)
            (root / "compliance").mkdir()
            (root / "compliance" / "x.sh").write_text(body)
            examined, found = scan(root)
            got = 1 if found else 0
            if examined != 1 or got != want:
                failures += 1
                print(f"FAIL: {body.strip()!r} gave {got}, want {want}")
    with tempfile.TemporaryDirectory() as t:
        if main(pathlib.Path(t)) != 2:
            failures += 1
            print("FAIL: an empty tree did not answer CANNOT CHECK")
    print(f"self-test: {len(cases) + 1 - failures} of {len(cases) + 1} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    sys.exit(main(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()))
