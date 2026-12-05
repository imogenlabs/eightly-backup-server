# Attack Trees

Trees for the four attacks that actually matter for a backup server: reading another tenant's
backups, RCE on a host being restored, exfiltrating the keys, and destroying backups. Leaves are
annotated with the control that closes them; **(was live)** marks a path that was exploitable
before the internal security review's remediation.

## Root 1: Read another tenant's backups (A-02/A-03)

- **1.1 Cross-tenant API access**
  - 1.1.1 List/read a datastore you don't own via the reader API **(was live)** → *closed by datastore owner isolation: `AccessibleBy`, every reader + datastore sub-resource through `authorizedGet`, 404-not-403*
  - 1.1.2 Hit a sub-resource (sync/verify/prune-gc/tasks) that skipped the ownership check **(was live)** → *closed by cross-tenant isolation: all routed through `authorizedGet`*
  - 1.1.3 Exploit an empty/legacy datastore that fails open **(was live)** → *closed by fail-closed empty-store handling: unowned → admin-only*
  - 1.1.4 Use 403-vs-404 as an existence oracle → *closed by cross-tenant isolation: uniform 404 on denial*
- **1.2 Filesystem read of chunks without the API**
  - 1.2.1 Read `<datastore>/.chunks/` directly → *chunks are AES-256-GCM at rest; without that datastore's `.ebs-key` (A-01) the bytes are ciphertext*
  - 1.2.2 Read the master key too → *requires host/root access; in scope of Root 2/3, not the tenant boundary. **Residual:** key sits beside ciphertext (see `07`)*
- **1.3 Steal a session/token to impersonate the owner**
  - 1.3.1 Forge `ebs_session` cookie → *closed by revocable sessions: HMAC-SHA256 + `TokenVersion`*
  - 1.3.2 Replay an expired API token **(was live)** → *closed by token-expiry handling: expiry parse fails CLOSED*
  - 1.3.3 Brute-force login → *closed by login throttle: 5-fail lockout, exponential backoff to 15m*

## Root 2: RCE on a host being restored (A-13-adjacent)

- **2.1 Malicious manifest filename → arbitrary file write on the restoring host **(was live, RCE-adjacent)**
  - 2.1.1 `..`/absolute/volume-prefixed filename escapes `dest` → *closed by `validManifestFilename`*
  - 2.1.2 Symlink planted by an earlier entry redirects a later write → *closed by `confinedRestorePath` (lexical `filepath.Rel` + symlink-parent `EvalSymlinks`)*
  - 2.1.3 Act on an unsigned/tampered manifest → *closed by `VerifyManifestSignature` before any write*
- **2.2 Server-side reader path traversal**
  - 2.2.1 Traversal in backup type/id/timestamp segments → *closed by `validSegment` whitelist + `withinRoot`*
- **2.3 Ingest a poisoned chunk that corrupts a later restore**
  - 2.3.1 Upload a chunk whose content ≠ its digest → *closed by chunk digest-verify before store*

## Root 3: Exfiltrate the keys (A-01/A-10/A-11)

- **3.1 Read cloud/remote target secrets from config **(was live)**
  - 3.1.1 Read cleartext S3 secret / remote token from the config file → *closed by secret encryption: `enc:v1:` host-bound encryption*
- **3.2 Pull keys out over an egress channel (SSRF)**
  - 3.2.1 Point a sync/cloud/webhook target at `169.254.169.254` or an internal host **(was live)** → *closed by netguard CheckIP*
  - 3.2.2 DNS-rebind after validation to reach an internal host **(was live)** → *closed by `Dialer` dial-time pin; SMTP `dialSMTP`*
- **3.3 Weaken the crypto so stored data is recoverable offline**
  - 3.3.1 Drive PBKDF2 iterations below the OWASP floor → *closed by the PBKDF2 ≥600k iteration gate*
  - 3.3.2 Reuse the manifest-signing key as the encryption key → *closed by HKDF subkey separation*
- **3.4 Read the master key off the host**
  - 3.4.1 Open the admin root shell → *closed by admin-gate + origin; **residual:** admin == host root by design*

## Root 4: Destroy backups (A-02/A-04)

- **4.1 GC/prune deletes live data **(was live, critical)**
  - 4.1.1 Trigger GC while a backup is in flight → *closed by `RunGCSafe` (active-session floor)*
  - 4.1.2 Trigger prune to `RemoveAll` an active snapshot dir → *closed by `RunPruneSafe` (force-keep active dirs)*
- **4.2 Resource exhaustion to crash the server mid-write**
  - 4.2.1 `.fidx` OOM **(was live)** → *closed by bounded allocation*
  - 4.2.2 Buffered-upload heap blow-up **(was live)** → *closed by streamed ingest + semaphore*
  - 4.2.3 Slowloris → *closed by inbound timeouts*
- **4.3 Corrupt config so the server loses its datastore map**
  - 4.3.1 Crash mid-rename destroys last-good config **(was live)** → *closed by config `.bak`/`.tmp` recovery + fail-loud*
