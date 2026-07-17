# EBS — Public-disclosure surface audit (the outside view)

**Target:** `imogenlabs/eightly-backup-server` @ `main` `f1d93f18fa` (Phase-8 worktree)
**Live:** https://backup.eight.ly (prod) · https://backup-dev.eight.ly (dev)
**Date:** 2026-06-18
**Phase:** Enterprise security-gauntlet **Phase 8 — Disclosure surface**
**Maintainer:** Imogen Labs · disclosure contact security@eight.ly / security@eight.ly
**Scope:** What does the outside world see *before it needs to ask?* This round inverts
the inside-view audits (the EBS-68 / Wave-4 remediation, SA-001…030 on EOS, the EBS
SA-027/EBS-98 error-hygiene fix). It asks what an **unauthenticated** HTTP probe of the
EBS origin and the shipped artifacts leak: response/banner headers, verbose error bodies
and stack traces, source maps or secrets in the shipped JS, directory listings, and
404/500 information. Disclosure *contact* plumbing (`.well-known/security.txt`,
`SECURITY.md`) is delivered alongside this doc.
**Method:** Static source + shipped-build review of the worktree. Evidence is `file:line`.
**No live exploitation** (the live origin was not probed from this run).

---

## §0 — Verification of the EBS-98 / SA-027 error-hygiene fix (carry-forward)

The Wave-4 remediation (EBS-68 epic, merge `4c274b8`, PR #56) established the error-hygiene
pattern: **log the raw error server-side, return a generic message to the client.** This
round re-verifies that the fix **held** on every public and network/host-recon surface.

| # | Surface | Live state @ `f1d93f18fa` | Verdict |
|---|---------|----------------------------|---------|
| 1 | Public agent enrolment (`/api/agents/enroll`) | Every error path returns a generic string; internals logged only — `pkg/api/agents/handlers.go:124-142` | CLEAN |
| 2 | Notification test (`/api/config/...`) | `log.Printf(...); writeErr(w, 502, "delivery failed")` — `pkg/api/config/handlers.go:369-377` | CLEAN |
| 3 | Backup data path (`/api/backup*`) | Deep failures collapse to `"open datastore key"` / `"datastore not found"`, never raw `err` — `pkg/api/backup/handlers.go:190-202` | CLEAN |
| 4 | Host-recon surfaces (`/api/node/*`, `/api/reader/*`) | **Zero** `err.Error()` passthrough in responses | CLEAN |
| 5 | Raw-err HTTP writes anywhere | `http.Error(w, err.Error())`, `fmt.Fprintf(w, …err)`, `w.Write([]byte(err…))` → **zero** matches in `pkg/api` + `cmd` | CLEAN |
| 6 | Panic → client stack trace | No custom panic dumper; `net/http` default logs the stack to **stderr only** and sends an empty `500` — no stack reaches the client | CLEAN |
| 7 | Unknown `/api/` route body | Fails closed with generic `403 "forbidden: no access policy for this route"` (default-deny, `pkg/api/auth/middleware.go:71-74`) — no path/banner leak | CLEAN |
| 8 | Config-read responses | Tokens / S3 secret keys masked before serialization (`maskRemote` / `maskS3`, `pkg/api/config/handlers.go:60-99`) | CLEAN |

**Error-hygiene verdict: the EBS-98 / SA-027 fix HELD.** No raw Go errors, stack traces,
SQL, `dial tcp`, or `exec:` output reach unauthenticated or remote callers through error
bodies. Two **admin-only** verbose-error residuals remain (L-1, L-2 below) — fragile, not
exposed. The one genuinely remote-unauthenticated information leak found this round is a
`http.FileServer` config gap, not an error-body regression (**H-1**).

---

## §1 — How EBS serves its public surface (so the findings are grounded)

EBS is a single Go binary. `cmd/eightly-backup/main.go`:

- All API handlers register on `http.DefaultServeMux`; everything is wrapped by
  `securityHeaders(authService.Middleware(mux))` (`main.go:166`).
- **Auth policy is default-deny** for `/api/` (`pkg/api/auth/policy.go`): an `/api/` path
  with no matching rule is `403`. **But every non-`/api/` path is unconditionally `public`**
  — `requiredAccess()` returns `accessPublic` for any path that is not `/api/` and not
  `/metrics` (`policy.go:127-130`). Static assets are intentionally public.
- The SPA / static tree is served from `./web/static/` via `http.FileServer`
  (`main.go:125-144`), with an SPA-fallback that rewrites unknown paths to `/`.
- `web/static/` is **gitignored** (build output). The committed source of truth for the
  shipped static files (including `.well-known/security.txt`) is
  `web/ebs-dashboard/public/`, which Vite copies into `web/static/` on `npm run build`.

This is what makes **H-1** real: the SPA-fallback guard checks "does the path open?" but
opening a *directory* succeeds, so the fallback is skipped and `http.FileServer`'s
auto-indexing takes over.

---

## §2 — Findings

| ID | Title | Severity | Real leak? |
|----|-------|----------|------------|
| H-1 | Unauthenticated directory listing at `/assets/` and `/.well-known/` | High (info-disclosure) | **Yes** |
| L-1 | Verbose filesystem error on datastore create (admin-only) | Low | Yes (admin-gated) |
| L-2 | Per-caller `err.Error()` passthrough on admin config/acl/agents routes | Low / Info | Borderline (admin-gated, fragile) |
| L-3 | `index.html` has no `robots` / `referrer` meta (appliance is unbranded to bots) | Low / hardening | **FIXED** (EBS-129) |
| L-4 | `sourcemap: false` is implicit, not pinned | Info / hardening | **FIXED** (EBS-129) |
| — | Source maps in shipped JS | — | **No** (none emitted) |
| — | Secrets / internal hosts in shipped JS | — | **No** (clean) |
| — | `Server:` / `X-Powered-By:` banner | — | **No** (none set) |
| — | `/api/system/version` fingerprint | — | **No** (auth-gated) |

---

### H-1 — Unauthenticated directory listing leaks the full feature inventory

**File:** `cmd/eightly-backup/main.go:125-144` (static handler) · `pkg/api/auth/policy.go:127-130`
(non-`/api/` paths are public).

**The bug.** Go's `http.FileServer` auto-generates an HTML directory index for any served
directory that lacks an `index.html`. EBS ships `index.html` **only at the static root**;
the subdirectories `web/static/assets/` and `web/static/.well-known/` have none:

```
$ find web/static -name index.html
web/static/index.html        # root only — assets/ and .well-known/ have no index
```

The SPA-fallback guard does **not** stop this. For a non-`/api/` request the handler does:

```go
// cmd/eightly-backup/main.go:127-137
if !strings.HasPrefix(r.URL.Path, "/api/") {
    requested := strings.TrimPrefix(r.URL.Path, "/")
    if requested != "" {
        if f, err := staticDir.Open(requested); err != nil {
            r.URL.Path = "/"        // unknown path → serve SPA index
        } else {
            f.Close()               // path exists → fall through to FileServer
        }
    }
}
// ...
fileServer.ServeHTTP(w, r)
```

`staticDir.Open("assets")` **succeeds** (it's a real directory), so the SPA rewrite is
skipped and the request falls through to `fileServer.ServeHTTP`, which renders the
directory listing. The route is unauthenticated because `requiredAccess` returns
`accessPublic` for every non-`/api/` path.

**Impact (CWE-548, Information Exposure Through Directory Listing).** `GET /assets/` returns
the complete list of code-split chunk filenames — 23 of them, each named for a product
feature:

```
AccessControl-*.js   Certificates-*.js   CloudTargets-*.js   Remotes-*.js
Shell-*.js           Notifications-*.js  AddDatastore-*.js   DatastoreDetail-*.js  …
```

That discloses the entire feature/page inventory (RBAC UI, certificate management, cloud
sync targets, an admin **shell**, remotes, notifications) to any unauthenticated remote
caller — a fingerprinting and recon aid that should require a login. `GET /.well-known/`
likewise lists its directory contents. No file *contents* beyond the already-public assets
leak, but the **inventory** itself is the disclosure.

**Fix (pick one; the first is cleanest):**

1. **Wrap the FileSystem to suppress directory indexes** (the standard `neuteredFileSystem`
   pattern): have `Open` on a directory whose `index.html` is absent return `os.ErrNotExist`,
   so the SPA fallback fires instead. Then `GET /assets/` → SPA index (`200`), never a listing.

2. **Reuse the already-open handle in the existing guard** — minimal diff in `main.go:131-135`:

   ```go
   if f, err := staticDir.Open(requested); err != nil {
       r.URL.Path = "/"
   } else {
       if fi, statErr := f.Stat(); statErr == nil && fi.IsDir() {
           r.URL.Path = "/"          // a directory → serve SPA, never auto-list
       }
       f.Close()
   }
   ```

**Acceptance:** `curl -s https://backup.eight.ly/assets/` returns the SPA `index.html`
(or `404`), **not** an HTML `<pre>` listing of chunk filenames. Same for `/.well-known/`
(the file `/.well-known/security.txt` must still resolve `200`).

---

### L-1 — Verbose filesystem error on datastore create (admin-only)

**File:** `internal/datastore/store.go:~134` → surfaced at `pkg/api/datastore/handlers.go:101`.

`store.go` wraps the `os.MkdirAll` failure as `fmt.Errorf("cannot create directory %s: %w",
path, err)` and the handler returns it verbatim with `writeErr(w, 400, err.Error())`. A
client therefore sees the server-side filesystem path and OS error class — e.g.
`mkdir /mnt/data/x: read-only file system` / `permission denied`.

**Impact.** Discloses server filesystem state (mount layout, RO/ENOSPC, permissions). It is
**admin-only** (`POST /api/datastores` is `accessAdmin`, `policy.go:79`) and the `path` is
admin-supplied, so this sits **below** the EBS-98 remote-unauth bar — Low.

**Fix.** Log the wrapped error server-side; return a generic
`"cannot create datastore directory (check path and permissions)"`.

---

### L-2 — Per-caller `err.Error()` passthrough on admin routes (the fragile pattern)

**Files:** ~30 `writeErr(w, http.StatusBadRequest, err.Error())` sites across
`pkg/api/config/handlers.go`, `pkg/api/datastore/jobs.go`, `pkg/api/acl/handlers.go`,
`pkg/api/agents/handlers.go:74,91`.

Every underlying error audited at these sites is a **validation sentinel**
(`"invalid datastore name…"`, `"already exists"`, `"path is required"`,
`"invalid name: must start with alphanumeric…"`) — benign, client-facing, and all on
`accessAdmin` routes. So today this is not a leak. But hygiene here is **per-caller** —
there is no central sanitizing writer — so any future error wrapped deeper through these
managers (a filesystem/exec/network error like L-1) would leak silently the moment it
reaches one of these `err.Error()` calls.

**Impact.** Info — a maintainability/footgun risk, not an active exposure.

**Fix (hardening).** Introduce one shared sanitized error writer that maps known
validation sentinels to client text and collapses everything else to a generic `500` +
server log. Removes the per-call footgun and makes L-1 impossible to reintroduce.

---

### L-3 — `index.html` carries no bot/referrer meta (appliance hygiene) — FIXED

> **Status: fixed under EBS-129.** `web/ebs-dashboard/index.html` now carries
> `<meta name="robots" content="noindex, nofollow">` and a `referrer: no-referrer`
> meta. The finding below is retained as the original analysis.

**File:** `web/ebs-dashboard/index.html` → `web/static/index.html`.

The shipped `index.html` has only `charset`, `viewport`, `title`, favicon, and the module
script tags — **no `<meta name="robots">`, no description, no generator/version fingerprint
tag** (good — nothing fingerprints the stack), **and no analytics script** (good — no public
site-id, unlike the homelabarr demo). EBS is a LAN/self-hosted appliance, not a public
marketing origin, so absent SEO meta is fine. The only hardening worth taking is an
explicit **`<meta name="robots" content="noindex, nofollow">`** so that if an instance is
ever exposed to the internet it is not indexed by crawlers.

**Impact.** Low / optional hardening — not a leak (the security headers, incl. a restrictive
CSP and `Referrer-Policy: strict-origin-when-cross-origin`, are already set server-side in
`securityHeaders`, `main.go:197-218`).

**Fix.** Add `<meta name="robots" content="noindex, nofollow">` to
`web/ebs-dashboard/index.html` (it propagates to `web/static/` on the next `npm run build`).

---

### L-4 — `sourcemap: false` is implicit, not pinned — FIXED

> **Status: fixed under EBS-129.** `sourcemap: false` is now pinned explicitly in
> `web/ebs-dashboard/vite.config.ts:19`, so it cannot be flipped on unnoticed by a
> config edit. The finding below is retained as the original analysis.

**File:** `web/ebs-dashboard/vite.config.ts`.

No `.map` files ship (`find web/static -name '*.map'` → empty); Vite's default
`build.sourcemap` is `false`, so original TypeScript source is **not** disclosed. The value
is implicit, though — a future config edit could flip it on unnoticed.

**Impact.** Info — no leak today; a guardrail.

**Fix.** Pin `build: { sourcemap: false }` explicitly in `vite.config.ts` so the
no-source-map posture is intentional and reviewable.

---

## §3 — Negative results (probed, confirmed clean)

These were checked specifically and found to leak **nothing** — recording them so the next
round doesn't re-litigate:

- **Source maps:** none emitted (§L-4). No `assets/*.js.map` in the shipped tree.
- **Secrets in shipped JS:** clean. Strict scans for `eyJ…` (JWT), `ghp_…`, `AKIA…`,
  `sk-…`, `xox[bpoas]-…` across all `web/static/assets/*.js` → **zero** matches. Keyword
  hits (`secret`, `token`, `password`) are all React internals
  (`SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED`), the Vite chunk loader
  (`__vite__mapDeps`), or **empty** form-state initializers / input labels (`secret_key:""`,
  `type:"password"` with a "leave blank to keep" placeholder). No baked credentials, no
  developer emails, no `TODO`/`FIXME` comments.
- **Internal / dev endpoints in JS:** clean. The only absolute URLs are public library
  doc/error links (react.dev, reactrouter.com, radix-ui.com, w3.org), Google Fonts, the
  public repo, a public Discord invite, and `https://wiki.eight.ly` (public docs). The SPA
  calls the backend over **relative `/api`** paths — no hardcoded backend origin. The lone
  `http://localhost` is react-router's `file://` fallback; the lone `192.168.1.0/24` is a
  CIDR-input **placeholder** string, not a real address. **No `*-dev` host, no real LAN IP.**
- **Other static files:** only intended assets + brand images + the valid `security.txt`.
  No `.env`, `.DS_Store`, `.git`, `*.orig`, `*.bak`, `config.json`, or bundle-analyzer
  `stats.html`.
- **`Server:` / `X-Powered-By:`:** **not set** by `securityHeaders` (`main.go:197-218`); Go's
  stdlib sends none by default. No framework banner.
- **`/api/system/version`:** **auth-gated** (`accessUser`, `policy.go:65`). The build version
  is disclosed only to logged-in users (and the startup stdout banner) — no unauthenticated
  version fingerprint.
- **Security headers:** present on every response — restrictive CSP (`default-src 'self'`,
  `object-src 'none'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and conditional HSTS
  (`max-age=63072000; includeSubDomains`, TLS-only). `main.go:197-227`.
- **404 / unknown-route bodies:** unknown `/api/` → generic `403` (default-deny); unknown
  non-API → SPA `index.html`. No filesystem path or banner in either.

---

## §4 — Disclosure plumbing delivered with this round

These ship alongside the audit (Phase-8 deliverables 1 & 2):

- **`.well-known/security.txt` (RFC 9116)** — committed source at
  `web/ebs-dashboard/public/.well-known/security.txt`; Vite copies it to the served
  `web/static/.well-known/security.txt` (the latter is gitignored build output). Fields:
  `Contact: mailto:security@eight.ly`, `Contact: mailto:security@eight.ly`,
  `Contact:` the GitHub advisory URL, `Expires: 2027-06-18T00:00:00.000Z`,
  `Preferred-Languages: en`, `Canonical: https://backup.eight.ly/.well-known/security.txt`,
  `Policy:` → `SECURITY.md`.
  **The `Expires` field is a hard RFC 9116 requirement and MUST be refreshed before
  2027-06-18** — an expired `security.txt` is treated as invalid by scanners. Regenerate
  (and re-sign, if signing is later adopted) at least annually.
- **`SECURITY.md`** — enhanced from a 3-line stub to a full coordinated-disclosure policy:
  supported-versions table (rolling single-binary; latest-only, no backports), dual-channel
  private intake (GitHub advisory preferred + `security@eight.ly`), a staged intake/SLA
  table (ack ≤48h, triage ≤5 business days, fix plan 7d Critical/High · 30d Medium/Low,
  public disclosure ≤90d coordinated), **safe-harbour** (own-systems-only / no DoS /
  minimise-exfil / good-faith), explicit out-of-scope, a scope list, the EBS security model,
  and a machine-readable cross-reference to `security.txt`.

---

## §5 — Out of scope for this round

- Live HTTP probing of `backup.eight.ly` / `backup-dev.eight.ly` (no exploitation per the
  gauntlet rules; findings are static-evidence-based). The H-1 acceptance check is a live
  `curl` to run post-deploy.
- `robots.txt` / `sitemap.xml` / `humans.txt` / `/.well-known/change-password` — EBS is a
  LAN appliance, not a crawlable marketing origin; the `noindex` meta (L-3) is the
  appropriate, lower-cost stance. Revisit only if a public marketing/docs origin ships.
- GitHub repo-admin security toggles (private vulnerability reporting, Dependabot, secret
  scanning) — owner-only; track in governance docs if/when a Phase-10 CI binder is added.
- OCI image LABEL metadata on container images — EBS ships as a host binary, not a
  published image, so OCI annotation labels are N/A here.

---

## §6 — Verdict

The EBS public-disclosure surface is **strong**, with one real fix to make:

- **Fix now:** **H-1** — disable `http.FileServer` directory auto-indexing so `/assets/` and
  `/.well-known/` stop leaking the feature inventory to unauthenticated callers.
- **Tighten (low):** **L-1** generic datastore-create error; **L-2** centralise a sanitized
  error writer to kill the per-caller `err.Error()` footgun.
- **Hardening (info):** **L-3** `noindex` meta; **L-4** pin `sourcemap: false`.
- **Confirmed clean:** error hygiene (EBS-98 held), shipped JS (no maps, no secrets, no
  internal hosts), no `Server`/version banner, masked config secrets, default-deny API,
  full security-header set.

Disclosure contact plumbing (`security.txt` + enhanced `SECURITY.md`) is in place and
RFC 9116-conformant.
