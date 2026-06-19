# CIS Docker Benchmark v1.6.0 — Eight.ly Backup Server (EBS) Posture

Scope: the container image (`Dockerfile`) and the host service unit
(`deploy/eightly-backup.service`) shipped by this repository.

EBS ships **two** deployment shapes and this binder covers both:

1. **Container** — the multi-stage `Dockerfile` produces a non-root distroless-ish
   Alpine runtime image.
2. **Host package** — the `.deb` (nfpm) installs a hardened systemd unit that runs
   the same binary as an unprivileged system user. Because EBS is most often
   deployed as a host appliance (it manages local ZFS/disks), CIS Section 5
   *runtime* controls are realized by **systemd sandboxing directives** rather than
   Docker `--security-opt` flags. The mapping is given per item.

Out of scope (operator responsibility): host Docker daemon flags (Section 2), host
filesystem (Section 1), registry configuration (Section 3), and the reverse
proxy / TLS terminator in front of EBS in production.

Status key: **[Met]** control present & evidenced · **[Partial]** partially met,
note explains the gap · **[N/A]** not applicable to EBS's architecture.

## Section 4 — Container Images & Build

### 4.1 Ensure a user for the container has been created — [Met]
`Dockerfile` creates a dedicated system user/group `ebs` (uid/gid 10001) and ends
with `USER ebs`; the data/config dirs are `chown`ed to it so the server writes
`users.json`, the auth secret, and the chunk store without root.
Evidence: `evidence/CIS-4.1-USER.txt`

### 4.2 Ensure containers use only trusted base images — [Met]
All three stages use official images **pinned by `@sha256:` digest** (`node:22-alpine`,
`golang:1.26-alpine`, `alpine:3.20`) for reproducible, substitution-proof builds; the
human-readable tag is retained in a comment above each `FROM`.
Evidence: `evidence/CIS-4.2-base-images.txt`

### 4.3 Ensure unnecessary packages are not installed — [Met]
The runtime stage installs only `ca-certificates` and `tzdata` via `apk add --no-cache`.
Build toolchains (node, Go) live in earlier stages and are discarded — only the
compiled static binary and built web assets are `COPY`'d into the runtime image.

### 4.6 Ensure HEALTHCHECK instructions have been added — [Partial — accepted]
The image has no baked-in `HEALTHCHECK`; the app serves an unauthenticated
`/api/health` (see `pkg/api/health/`) that the operator wires as the
compose/orchestrator healthcheck. **Compensating control:** the health endpoint
exists and is documented; deliberately not hard-coded into the image so the probe
URL/interval stays deployment-agnostic, and the minimal Alpine runtime ships no
`curl`/`wget` to invoke from a `HEALTHCHECK CMD` without bloating the image. The
EBS-121..129 detection/authz work does not change this infra-shape trade-off, so
it is recorded as an accepted residual (see `compliance/posture.md`), not a fix.
Evidence: `evidence/CIS-4.6-healthcheck.txt`

### 4.7 Ensure update instructions are not used alone — [Met]
There is no standalone `apk upgrade`; the single `apk add --no-cache` pins to the
digest-locked base, so the layer is reproducible.

### 4.9 Ensure COPY is used instead of ADD — [Met]
Zero `ADD` instructions; all file movement uses `COPY` (including `COPY --from`
stage copies). Evidence: `evidence/CIS-4.2-base-images.txt` (ADD count = 0).

### 4.10 Ensure secrets are not stored in Dockerfiles — [Met]
No literal secrets in the image. The only secret-adjacent `ENV` values are
**paths** (`EBS_USERS_PATH`, `EBS_AUTH_SECRET_PATH`); the auth secret itself is
generated with `crypto/rand` on first boot (`pkg/api/auth/session.go`,
`loadOrCreateSecret`, written `0600`).
Evidence: `evidence/CIS-4.10-no-secrets.txt`

### 4.11 Ensure only verified packages are installed — [Met]
Go modules are integrity-checked against `go.sum`; the frontend uses `npm ci` with
a committed lockfile. `govulncheck` gates every PR (`.github/workflows/ci.yml`).

## Section 5 — Container Runtime (realized via systemd sandbox for the host appliance)

The host `.deb` runs EBS under the hardened unit `deploy/eightly-backup.service`.
The directives below are the systemd equivalents of the Docker runtime controls.
Evidence for this whole section: `evidence/CIS-5.x-systemd-hardening.txt`.

### 5.3 Ensure Linux kernel capabilities are restricted — [Met]
`CapabilityBoundingSet=` and `AmbientCapabilities=` are both **empty** — the
service runs with zero capabilities. Container parity: the image runs as uid 10001
(no `cap_add`).

### 5.4 Ensure privileged containers are not used — [Met]
The unit grants no privilege; `NoNewPrivileges=yes` forbids escalation. The image
defines no privileged requirement.

### 5.5 Ensure sensitive host directories are not mounted — [Met]
`ProtectSystem=strict` makes the entire filesystem read-only except the two
explicitly listed `ReadWritePaths=/var/lib/eightly-backup /etc/eightly-backup`.
`ProtectHome=yes` hides `/home`, `/root`, `/run/user`.

### 5.7 Ensure privileged ports are not mapped — [Met]
EBS binds `:8007` (unprivileged). The unit grants no `CAP_NET_BIND_SERVICE`, and
the Dockerfile `EXPOSE 8007` is likewise > 1024.

### 5.9 Ensure host network namespace is not shared — [N/A / operator]
The systemd appliance runs in the host net namespace by design (it is the host
service). For the container shape, the operator must not use `--network host`;
`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` limits the socket families it
can open either way.

### 5.10 Ensure memory usage is limited — [Partial — accepted]
No `MemoryMax=` in the unit. **Compensating control:** the chunk-store/`.fidx`
reader enforces *application*-level memory bounds (the EBS-108 fuzz gate runs the
reader under `GOMEMLIMIT=1GiB` in CI), so a crafted index cannot drive an
unbounded allocation regardless of the cgroup cap. A hard `MemoryMax=` directive
is left unset by default because it OOM-kills legitimate large restores on
correctly-sized hosts; it is the recommended operator add-on for hostile
multi-tenant boxes and is documented as such. Accepted residual (`posture.md`).

### 5.12 Ensure root filesystem is mounted read-only — [Met]
`ProtectSystem=strict` + scoped `ReadWritePaths` = read-only root with only the
data/config dirs writable. Container parity: only the two declared `VOLUME`s are
writable; the binary and web assets are immutable image layers.

### 5.14 / 5.25 Ensure no-new-privileges is set — [Met]
`NoNewPrivileges=yes`. `RestrictSUIDSGID=yes` additionally blocks setuid/setgid
bit creation.

### 5.15 Ensure host's process namespace is not shared — [Met]
Default isolation; the unit adds `RestrictNamespaces=yes` so the service cannot
create new namespaces, and `PrivateTmp=yes` gives it a private `/tmp`.

### 5.19 Ensure kernel modules / tunables cannot be altered — [Met]
`ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`,
`LockPersonality=yes`.

### 5.29 / 5.31 Ensure the Docker socket is not mounted (and not writable) — [Met]
Neither the image nor the unit mounts `docker.sock`. EBS does not talk to the Docker
API for its own operation; the optional backup *agent* (`internal/agent/volume.go`)
shells out to `docker volume inspect` only when an operator runs the agent against a
Docker host — that is a separate binary, not the server, and uses argv form (no
shell). Evidence: `evidence/ASVS-V5.3.8-exec.txt`.

## Residual / operator-owned

| Item | Status | Note |
|------|--------|------|
| 4.6 HEALTHCHECK | Partial — accepted | App `/api/health` exists; operator wires the probe (minimal Alpine ships no curl/wget to bake a CMD). Accepted residual. |
| 5.10 MemoryMax | Partial — accepted | App-level bounds + CI fuzz gate (`GOMEMLIMIT=1GiB`); add `MemoryMax=` for hostile hosts. Accepted residual. |
| 5.1 AppArmor/seccomp | Operator | systemd `ProtectSystem`/`RestrictNamespaces` cover most of the surface; operators on a Docker host should add a seccomp/AppArmor profile |

Both Partial rows are **accepted appliance trade-offs** (infra-shape choices the
EBS-121..129 detection/authz remediation does not bear on), with the compensating
controls noted above and registered in `compliance/posture.md`.
