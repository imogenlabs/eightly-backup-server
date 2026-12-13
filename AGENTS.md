# AGENTS.md: Eight.ly Backup Server

A backup server you run yourself: one Go binary and a React dashboard. Eight.ly OS and the
`ebs-agent` (Windows, macOS, Linux, Docker volumes) back up to it. It stores each piece once,
encrypts it, and can keep a copy in the cloud that ransomware cannot rewrite.

## Commands

Run these before saying anything is done, and paste the real output. They are what CI runs.

```bash
go vet ./...
go test -short -count=1 -timeout 300s -p 4 ./...
CGO_ENABLED=0 go build -o /dev/null ./cmd/eightly-backup ./cmd/ebs-agent
bad=""                                                              # the agent elsewhere
for t in linux/arm64 darwin/arm64 darwin/amd64 windows/amd64; do
  GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go vet $(go list -deps ./cmd/ebs-agent | grep "^$(go list -m)/") || bad="$bad $t"
done; [ -z "$bad" ] || { echo "vet FAIL:$bad"; false; }
python3 scripts/check-no-wget.py && python3 scripts/check-no-wget.py --self-test
python3 scripts/check-no-local-paths.py && python3 scripts/check-no-local-paths.py --self-test
python3 scripts/check-release-notes.py && python3 scripts/check-release-notes.py --self-test
python3 scripts/announce-release.py --self-test
(cd web/ebs-dashboard && npm ci && npx tsc --noEmit && npm test && npm run build)
```

CI also runs `govulncheck ./...`, `./scripts/gosec-check.sh` and a short fuzz pass of the
index reader. Run them when you touch dependencies, crypto or anything that parses input.

## Code rules

- The server is Linux only. The agent (`cmd/ebs-agent`, `internal/agent`) runs on Linux,
  macOS and Windows; keep platform code in files with build tags.
- Handlers parse the request and write the response. The work lives in service functions.
- New Go files stay under 1,000 lines and dashboard files under 500. Do not grow a file
  that is already over; split it.
- Format the Go you change with `gofmt`.
- Every new `/api/` route needs a rule in `pkg/api/auth/policy.go`. A route without one is
  refused for everyone, admins included, on purpose.
- An unknown datastore and one the caller does not own both answer 404. Never "fix" that
  to 403: it would tell a stranger which datastores exist.
- Live code uses `RunGCSafe` and `RunPruneSafe`. `RunGC` and `RunPrune` ignore backups in
  progress and can delete one.
- Anything that writes to a datastore calls `MarkChanged`, or the next cleanup may be
  skipped. Anything that publishes a backup calls `NoteSnapshotPublished`; anything that
  removes one goes through `removeSnapshot`.
- `OpenChunkIndex` returns one shared handle per datastore. Never `Close` it in a caller.
- `PutChunkRaw` skips verification. Never feed it a digest that came from a client.
- A restore treats everything the server sends as untrusted: names, paths, metadata.
- The agent's `-pre`/`-post` hooks run through a shell because they come only from the
  owner's own command line. Nothing from the server or a backup may ever reach them.
- `cmd/eightly-backup/main.go` builds the session manager before the watchdog, the mount
  watcher and the scheduler, so cleanup knows which backups are in progress. Keep that order.
- Schedules are named cadences, not cron strings. `internal/scheduler` lists the names.
- The Go version in `Dockerfile` must be at least the `go` and `toolchain` lines in
  `go.mod`. Change them together.
- Dashboard: shadcn components and theme tokens only, never a hardcoded color. Reads may
  use `fetch`; anything that changes state uses `apiFetch`, which sends the CSRF header.
- Source maps stay off in `vite.config.ts` and `index.html` keeps `noindex`. Both are
  deliberate.
- Never commit `web/static/`. The build writes it.

## Tests

Never change a test to make code pass. A failing test means the code is wrong: fix the
code. Never edit an assertion, an expected value or the setup a test checks, and never
delete or skip a test. If a test itself looks wrong, stop and say why.

A fix starts with a test that fails without it. A security fix proves the attack's
result was never written, beside a test that the normal case still works.

A test package that writes chunks needs a `TestMain` that calls `CloseAllChunkIndexes`, or
the suite leaks a database per test and times out. A test that expects cleanup to remove a
fresh unused chunk must backdate it first; fresh chunks are protected on purpose.

Run the dashboard tests on Node 20, as CI does. Node 25 and later fail them: their built-in
`localStorage` hides the test browser's.

## Rules special to this repository

- Never name another company's backup product anywhere: code, comments, docs, commit
  messages, pull requests, release notes.
- Nothing private goes in the repository: no people's names, emails, home or office
  addresses, host names, IP addresses, logins, keys or tokens.
- The public history is never rewritten: no force push, no rebased `main` or `dev`, and
  tags never move.
- The agent's exit codes mean what `docs/agent.md` says: 0 everything came back, 3 it
  finished but left something off, 1 it failed, 2 the command line could not be used.
  Scripts depend on them. Never change what one means.
- Customer words (release notes, README, dashboard text) are plain: what the owner gets,
  not version strings or internal names. `scripts/check-release-notes.py` checks the notes.

## Branches, pull requests and releases

- One ticket, one branch, one pull request into `dev`.
- Branch `type/KEY-short-slug`; commits and pull request titles `type: KEY subject`.
  Types: feat, fix, docs, test, refactor, perf, chore, ci, build.
- No `Co-Authored-By` lines.
- A push to `dev` deploys the test server. `main` changes only by a release pull request
  from `dev`, merged with a merge commit, never a squash.
- A signed `v*` tag on `main` builds the release and deploys production. The release notes
  go in `docs/release-notes/<tag>.txt` before the tag.
- Read every review comment before merging. Fix a real fault in behavior and every
  security finding before the merge; answer the rest.

## Forbidden outright

- Any recursive force delete, in any spelling.
- `git stash`, or any git command that throws away uncommitted work.

## When you are sent as a worker

You get one ticket key and a written brief. Work only in the worktree you were given.
Commit locally and stop: never push or merge. If a hook, check or command blocks you and
you cannot fix it honestly, stop and say why in one paragraph. End with the files changed,
the commands you ran with their exit codes, and anything you could not do.

## Read when

| When you are about to...                         | Read                          |
|--------------------------------------------------|-------------------------------|
| Find your way around the code                    | docs/architecture.md          |
| Build from source                                | docs/building.md              |
| Number a release or write its notes              | docs/versioning.md            |
| Change the agent or its command line             | docs/agent.md                 |
| Touch encryption, keys or signed manifests       | docs/manifest-signing.md, docs/threat-model/ |
| Change the audit log                             | docs/audit-store.md           |
| Change how restores from the cloud work          | docs/restore-from-cloud.md    |
| Describe a feature to customers                  | docs/features.md              |
| Handle a security report                         | SECURITY.md, docs/INCIDENT-RESPONSE.md |
| Contribute from outside                          | CONTRIBUTING.md, CLA.md       |
