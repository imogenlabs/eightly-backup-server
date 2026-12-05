#!/usr/bin/env python3
"""Announce an Eight.ly Backup Server release in the Imogen Labs Discord.

Copied from Eight.ly OS (scripts/announce-release.py). Posts one message per
release, built from the release's customer notes (docs/release-notes/<tag>.txt).

    announce-release.py --tag v0.2.0         post it (webhook in DISCORD_WEBHOOK_URL)
    announce-release.py --tag v0.2.0 --print
                                             print the message, post nothing
    announce-release.py --self-test

A missing webhook is a failure, never a skip: a skip that exits 0 is how the
OS went a month with no announcements and nothing red. The webhook URL is never
printed.

Exit status: 0 posted (or printed), 1 not announced.
"""
import argparse
import http.server
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRET = "DISCORD_IMOGENLABS_WEBHOOK"
REPO = "imogenlabs/eightly-backup-server"
GUIDE_URL = "https://wiki.eight.ly/guides/backup/"
STABLE_TAG = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
# A hash has letters and digits; a plain number such as 1048576 is not one.
COMMIT_HASH = re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{7,40}\b")
DISCORD_LIMIT = 2000


def notes_checker():
    """The customer-words rules, from scripts/check-release-notes.py."""
    spec = importlib.util.spec_from_file_location(
        "check_release_notes", ROOT / "scripts" / "check-release-notes.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def compose(tag, notes):
    head = f"**Eight.ly Backup Server {tag} is out.**\n\nWhat changed:\n"
    tail = (f"\n\nUpdate the server first, then the agents. "
            f"Install and update guide: {GUIDE_URL}")
    lines = [f"- {n}" for n in notes]
    # Discord refuses a message over 2000 characters. Drop whole notes from the
    # end rather than cut one in half, and say how many are left out.
    for keep in range(len(lines), -1, -1):
        body = lines[:keep]
        if keep < len(lines):
            body = body + [f"- And {len(lines) - keep} more, listed in the release notes."]
        text = head + "\n".join(body) + tail
        if len(text) <= DISCORD_LIMIT:
            return text
    raise ValueError("the message cannot fit in one Discord post")


def message_problems(text, checker):
    """Anything in the message a customer should not read."""
    words = text.replace(GUIDE_URL, "")
    found = [k.group(0) for k in checker.TICKET_KEY.finditer(words)
             if k.group("project") not in checker.NOT_TICKETS]
    found += COMMIT_HASH.findall(words)
    found += [m.group(0) for m in checker.DEVELOPER_WORDS.finditer(words)]
    found += [m.group(0) for m in checker.DEVELOPER_CAPS.finditer(words)]
    return sorted(set(found))


def build(tag, notes_dir):
    """Return (message, None) or (None, reason it cannot be announced)."""
    if not STABLE_TAG.match(tag):
        return None, f"{tag!r} is not a release tag like v2.3.69"
    path = Path(notes_dir) / f"{tag}.txt"
    if not path.is_file():
        return None, f"{path} does not exist, so there is nothing to tell customers"
    checker = notes_checker()
    text = path.read_text(encoding="utf-8")
    found = checker.problems_in(text)
    if found:
        return None, f"{path} is not in customer words: " + "; ".join(
            f"line {n}: {reason}" for n, _, reason in found)
    notes = [line[2:].strip() for _, line in checker.note_lines(text)]
    message = compose(tag, notes)
    bad = message_problems(message, checker)
    if bad:
        return None, "the message carries words a customer should not read: " + ", ".join(bad)
    return message, None


def post(url, message):
    payload = json.dumps({"content": message, "allowed_mentions": {"parse": []}}).encode()
    sep = "&" if "?" in url else "?"
    req = urllib.request.Request(
        url + sep + "wait=true", data=payload, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "eightly-release-announcer"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read() or b"{}")
            return resp.status, body.get("id", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read(300).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError) as e:
        # str(e) can carry the URL's host; the reason's type is enough.
        return 0, type(e).__name__


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tag")
    ap.add_argument("--print", action="store_true", dest="print_only")
    ap.add_argument("--notes-dir", default=str(ROOT / "docs" / "release-notes"))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.tag:
        ap.error("--tag is required")

    url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if not url and not args.print_only:
        print(f"::error::{args.tag} was NOT announced: the {SECRET} secret is not set on "
              f"{REPO}. Create a webhook in the Imogen Labs announcements channel, add it as "
              f"that repository secret, then run the 'Announce release' workflow with this tag.",
              file=sys.stderr)
        return 1

    message, reason = build(args.tag, args.notes_dir)
    if reason:
        print(f"::error::{args.tag} was NOT announced: {reason}", file=sys.stderr)
        return 1
    if args.print_only:
        print(message)
        return 0

    status, detail = post(url, message)
    if not 200 <= status < 300:
        print(f"::error::{args.tag} was NOT announced: Discord answered "
              f"{status or 'nothing'} ({detail}). The webhook may have been deleted; "
              f"check the {SECRET} secret.", file=sys.stderr)
        return 1
    print(f"Announced {args.tag} in the Imogen Labs announcements channel (message {detail}).")
    # The workflow reads this line to write the receipt into the release.
    print(f"message-id={detail}")
    return 0


class _FakeDiscord(http.server.BaseHTTPRequestHandler):
    status = 200
    seen = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        type(self).seen.append((self.path, json.loads(body)))
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"id": "123"}' if type(self).status == 200 else b'{"message": "Unknown Webhook"}')

    def log_message(self, *_):
        pass


def self_test():
    """Run the real script against a fake Discord, and against no secret at all."""
    server = http.server.HTTPServer(("127.0.0.1", 0), _FakeDiscord)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    hook = f"http://127.0.0.1:{server.server_port}/api/webhooks/1/token"
    notes = tempfile.mkdtemp(prefix="announce-notes-")
    good = ("# What changed in v9.9.9\n"
            "- Save a recovery key and rebuild a new server from its cloud copy if the original is lost.\n"
            "- Folders given through a link are backed up with all their files.\n")
    Path(notes, "v9.9.9.txt").write_text(good, encoding="utf-8")
    Path(notes, "v9.9.9-rc1.txt").write_text(good, encoding="utf-8")
    Path(notes, "v9.9.8.txt").write_text("- EBS-195: wire the release announcer\n", encoding="utf-8")
    long_note = "- " + "Your backups keep running while the server updates itself. " * 6 + "\n"
    Path(notes, "v9.9.7.txt").write_text(long_note * 12, encoding="utf-8")

    bad = 0
    cases = 0

    def run(tag, webhook, status=200):
        _FakeDiscord.status = status
        _FakeDiscord.seen = []
        env = {k: v for k, v in os.environ.items() if k != "DISCORD_WEBHOOK_URL"}
        if webhook is not None:
            env["DISCORD_WEBHOOK_URL"] = webhook
        p = subprocess.run([sys.executable, __file__, "--tag", tag, "--notes-dir", notes],
                           env=env, capture_output=True, text=True)
        return p, list(_FakeDiscord.seen)

    def expect(label, ok, detail):
        nonlocal bad, cases
        cases += 1
        if not ok:
            print(f"::error::self-test {label}: {detail}")
            bad += 1

    for label, webhook in (("no secret", None), ("an empty secret", ""), ("a blank secret", "  ")):
        p, seen = run("v9.9.9", webhook)
        expect(label, p.returncode != 0 and SECRET in p.stderr and "NOT announced" in p.stderr
               and not seen, f"exit {p.returncode}, {len(seen)} posts, stderr {p.stderr!r}")

    p, seen = run("v9.9.9", hook)
    msg = seen[0][1] if len(seen) == 1 else {}
    content = msg.get("content", "")
    expect("a release is announced once", p.returncode == 0 and len(seen) == 1,
           f"exit {p.returncode}, {len(seen)} posts, stderr {p.stderr!r}")
    expect("the posted message id is printed for the receipt", "message-id=123" in p.stdout.splitlines(),
           repr(p.stdout))
    expect("the post names the version and links where to get it",
           "Eight.ly Backup Server v9.9.9 is out" in content and GUIDE_URL in content,
           repr(content))
    expect("the post carries the customer notes",
           all(line[2:] in content for line in good.splitlines() if line.startswith("- ")),
           repr(content))
    expect("the post has no ticket keys, hashes or developer words",
           bool(content) and not message_problems(content, notes_checker()), repr(content))
    expect("the post cannot ping anyone", msg.get("allowed_mentions") == {"parse": []}, repr(msg))
    expect("Discord is asked to confirm the post", bool(seen) and "wait=true" in seen[0][0],
           repr(seen))
    expect("the webhook never reaches the log", hook not in p.stdout + p.stderr,
           repr(p.stdout + p.stderr))

    # The notes are screened before the message is built, so the message's own
    # screen only matters for what the template adds; drive it directly.
    checker = notes_checker()
    for label, text in (("a ticket key", "Fixed in EBS-195."), ("a commit hash", "Built from 5c1d7e2f9a."),
                        ("a developer word", "See the pull request."), ("a capitals word", "Faster CI for everyone.")):
        expect(f"the message screen catches {label}", bool(message_problems(text, checker)), text)
    expect("the message screen passes plain words",
           not message_problems(compose("v9.9.9", ["Backups restore again."]), checker), "")
    expect("the message screen passes an ordinary number",
           not message_problems(compose("v9.9.9", ["Backups with 1048576 files now finish."]), checker), "")

    p, seen = run("v9.9.8", hook)
    expect("notes with a ticket key are refused", p.returncode != 0 and not seen
           and "ticket key" in p.stderr, f"exit {p.returncode}, {len(seen)} posts, {p.stderr!r}")
    p, seen = run("v9.9.6", hook)
    expect("a release with no notes is refused", p.returncode != 0 and not seen,
           f"exit {p.returncode}, {len(seen)} posts")
    p, seen = run("v9.9.9-rc1", hook)
    expect("a prerelease tag is refused", p.returncode != 0 and not seen
           and "not a release tag" in p.stderr, f"exit {p.returncode}, {len(seen)} posts, {p.stderr!r}")
    p, seen = run("v9.9.9", hook, status=404)
    expect("a deleted webhook goes red", p.returncode != 0 and "404" in p.stderr
           and hook not in p.stderr, f"exit {p.returncode}, {p.stderr!r}")
    p, seen = run("v9.9.7", hook)
    content = seen[0][1]["content"] if seen else ""
    expect("long notes fit one post and say what was left out",
           p.returncode == 0 and 0 < len(content) <= DISCORD_LIMIT and "more, listed" in content,
           f"exit {p.returncode}, length {len(content)}")

    server.shutdown()
    if bad:
        return 1
    print(f"release-announcer self-test OK ({cases} cases against a fake Discord, "
          "including a missing secret going red without posting)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
