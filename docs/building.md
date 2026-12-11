# Build from source

## Requirements

- Go (the version in `go.mod`)
- Node.js 22 and npm, for the dashboard

## Build

```bash
git clone https://github.com/imogenlabs/eightly-backup-server.git
cd eightly-backup-server

# The dashboard first: it is written to web/static and served by the server
cd web/ebs-dashboard && npm ci && npm run build && cd ../..

# The server and the agent
CGO_ENABLED=0 go build -ldflags "-X main.buildVersion=dev" -o eightly-backup ./cmd/eightly-backup/
CGO_ENABLED=0 go build -ldflags "-X main.buildVersion=dev" -o ebs-agent ./cmd/ebs-agent/
```

Nothing needs a C compiler: the SQLite driver is pure Go, so cross-compiling is just `GOOS` and `GOARCH`.

The server serves the dashboard from `./web/static`, relative to where you start it, so run it from the repository root:

```bash
EBS_USERS_PATH=./users.json EBS_AUTH_SECRET_PATH=./auth-secret ./eightly-backup
```

## What it is built with

| Layer | Technology |
|:--|:--|
| Server | Go, one binary, no C dependencies |
| Dashboard | React 19, TypeScript, Vite, shadcn/ui and Tailwind CSS |
| Sign-in | Bcrypt passwords, HMAC-signed revocable session cookies, per-route roles, CSRF protection and login throttling |
| Metadata | SQLite (pure Go) for the chunk cache and audit log; JSON files for settings |
| Shell | A WebSocket terminal (xterm.js), admin only |

## Test

```bash
go vet ./...
go test -short ./...
cd web/ebs-dashboard && npm test && npx tsc --noEmit
```

A few tests wait on timers. If one fails on a busy machine, run it again before looking for a bug.

## Contributing

Contributions are accepted under the [CLA](../CLA.md); see [CONTRIBUTING.md](../CONTRIBUTING.md). Open an issue before a large change. Please keep a change small enough to read in one sitting, add a test that fails without it, and do not open public issues for security problems (see [SECURITY.md](../SECURITY.md)).

Conventions the code follows:

- Go files stay under about a thousand lines, and handlers stay separate from the code that does the work.
- The dashboard uses shadcn components and theme tokens, never fixed colours.
- A new `/api/` route needs a rule in `pkg/api/auth/policy.go`, or it is refused for everyone.
- Use `RunGCSafe` and `RunPruneSafe`. The versions without `Safe` do not know about running backups.

## Releases

Pushing a `v*` tag builds the image, the Debian package and the agent binaries for five platforms, and publishes them to GitHub Releases and to `ghcr.io/imogenlabs/eightly-backup-server`.

### The agent on macOS and Windows

Every pull request checks the agent on all five platforms it ships for. CI builds and vets it, and compiles its tests, for Linux on ARM, macOS on Apple silicon and Intel, and Windows. It also runs the agent's tests on GitHub's own macOS and Windows machines. A few tests start the real server inside the test run, and the server does not build for Windows, so those tests run on Linux and macOS only.

CI does not back up a real machine. Before tagging a release that changes the agent, prove it by hand on a real Mac and a real Windows PC: build the agent from a fresh clone at the commit you will tag, back up a folder that holds nested folders, a large file and a file open in another program, restore it to a new place, and compare the two copies. The tag then builds the published agent from that same commit.
