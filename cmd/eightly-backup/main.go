package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/imogenlabs/eightly-backup-server/internal/audit"
	bkp "github.com/imogenlabs/eightly-backup-server/internal/backup"
	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
	cfgstore "github.com/imogenlabs/eightly-backup-server/internal/config"
	ds "github.com/imogenlabs/eightly-backup-server/internal/datastore"
	"github.com/imogenlabs/eightly-backup-server/internal/mountwatch"
	"github.com/imogenlabs/eightly-backup-server/internal/platform"
	"github.com/imogenlabs/eightly-backup-server/internal/scheduler"
	"github.com/imogenlabs/eightly-backup-server/internal/session"
	"github.com/imogenlabs/eightly-backup-server/internal/shell"
	"github.com/imogenlabs/eightly-backup-server/internal/watchdog"
	pkgacl "github.com/imogenlabs/eightly-backup-server/pkg/api/acl"
	pkgagents "github.com/imogenlabs/eightly-backup-server/pkg/api/agents"
	pkgaudit "github.com/imogenlabs/eightly-backup-server/pkg/api/audit"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	pkgbackup "github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
	pkgchecks "github.com/imogenlabs/eightly-backup-server/pkg/api/checks"
	pkgcfg "github.com/imogenlabs/eightly-backup-server/pkg/api/config"
	pkgds "github.com/imogenlabs/eightly-backup-server/pkg/api/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/health"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/node"
	pkgreader "github.com/imogenlabs/eightly-backup-server/pkg/api/reader"
)

var buildVersion = "dev"

func main() {
	if err := cfgstore.EnsureDirectories(); err != nil {
		log.Fatal(err)
	}

	platform.BuildVersion = buildVersion

	authService, err := auth.NewService(
		os.Getenv("EBS_USERS_PATH"),
		os.Getenv("EBS_AUTH_SECRET_PATH"),
	)
	if err != nil {
		log.Fatalf("auth service init failed: %v", err)
	}

	// EBS-125: durable, tamper-evident security audit store. Installed as the
	// process-global default so the auth seclog hook routes [SECURITY] events
	// into it (in addition to the journal). A failure to open is non-fatal — the
	// journal logging still works and the audit API simply returns 503 — so a bad
	// disk can't keep the server from booting.
	auditPath := audit.DefaultPath
	if p := os.Getenv("EBS_AUDIT_DB_PATH"); p != "" {
		auditPath = p
	}
	auditStore, err := audit.Open(auditPath)
	if err != nil {
		log.Printf("[audit] failed to open audit store at %s: %v (continuing without durable audit)", auditPath, err)
	} else {
		audit.SetDefault(auditStore)
		defer auditStore.Close()
		log.Printf("[audit] tamper-evident security audit store ready at %s", auditPath)
	}

	// EBS-126 (RR-06): strict manifest-signature mode. When
	// EBS_REQUIRE_SIGNED_MANIFESTS=1, every server read path rejects unsigned
	// legacy manifests (tampered signatures are already rejected). Default OFF for
	// backward compatibility with datastores that predate manifest signing — see
	// docs/manifest-signing.md for the upgrade path.
	if requireSignedManifestsEnabled() {
		chunkfmt.SetRequireSignedManifests(true)
		log.Println("[manifest] strict mode ON: unsigned manifests will be rejected on read")
	}

	healthHandler := health.NewHandler()
	healthHandler.RegisterRoutes(http.DefaultServeMux)

	dsMgr, err := ds.NewManager()
	if err != nil {
		log.Fatalf("datastore manager init failed: %v", err)
	}
	// Cleanup checks what is on disk against each datastore's list of backups;
	// that a list exists is kept with the datastore's registration (EBS-220).
	bkp.InventoryStarted = dsMgr.InventoryStarted
	bkp.MarkInventoryStarted = dsMgr.MarkInventoryStarted
	// A server older than the list drops that record when it saves the
	// registrations; a list that is there puts it back.
	for _, store := range dsMgr.List() {
		bkp.NoteExistingInventory(store.Path)
	}

	nodeHandler := node.NewHandler(dsMgr)
	nodeHandler.RegisterRoutes(http.DefaultServeMux)

	cfgMgr, err := cfgstore.NewManager()
	if err != nil {
		log.Fatalf("config manager init failed: %v", err)
	}

	// Allow programmatic/inter-server access via "Authorization: Bearer <token>"
	// using the hashed API tokens, alongside the cookie session.
	authService.TokenInfoVerifier = func(bearer string) (string, string, string, bool) {
		return cfgMgr.VerifyAPITokenInfo(bearer, time.Now())
	}

	// The session manager tracks in-flight upload sessions. It is constructed
	// before the GC/prune triggers (datastore handler, mountwatch, scheduler) so
	// they can be made session-aware and never delete a backup that is still
	// uploading (EBS-107). It runs a background cleanup goroutine; sessionMgr.Close()
	// stops it. The server runs for the process lifetime (ListenAndServe below
	// never returns normally), so the OS reclaims it on exit — but repeated
	// construction (tests) must Close to avoid leaking a goroutine per instance.
	sessionMgr := session.NewSessionManager(dsMgr)
	defer sessionMgr.Close()

	dsHandler := pkgds.NewHandler(dsMgr, cfgMgr, sessionMgr)
	dsHandler.SetOwnerNames(func(userID string) string {
		if u := authService.Store.ByID(userID); u != nil {
			return u.Username
		}
		return ""
	})
	dsHandler.RegisterRoutes(http.DefaultServeMux)

	cfgHandler := pkgcfg.NewHandler(cfgMgr)
	cfgHandler.RegisterRoutes(http.DefaultServeMux)

	// Stale-backup watchdog: alert configured targets when a group misses its
	// expected backup window (a failed/missed backup shows up as a stale group).
	go watchdog.New(dsMgr, cfgMgr).Start(context.Background())

	// Removable-disk watcher: run pending verify/prune/GC jobs when a rotation
	// disk is reconnected, and alert when one hasn't been seen in a while.
	go mountwatch.New(dsMgr, cfgMgr, sessionMgr).Start(context.Background())

	// Job scheduler: run verify/prune-GC/sync jobs when their configured
	// schedule (hourly/daily/weekly/monthly) comes due.
	sched := scheduler.New(dsMgr, cfgMgr, sessionMgr)
	dsHandler.SetRecoveryCheckRunner(sched.RunRecoveryCheckNow)
	go sched.Start(context.Background())

	aclHandler := pkgacl.NewHandler(cfgMgr)
	aclHandler.RegisterRoutes(http.DefaultServeMux)

	agentsHandler := pkgagents.NewHandler(cfgMgr)
	agentsHandler.RegisterRoutes(http.DefaultServeMux)

	backupHandler := pkgbackup.NewHandler(sessionMgr, dsMgr)
	backupHandler.RegisterRoutes(http.DefaultServeMux)

	readerHandler := pkgreader.NewHandler(dsMgr)
	readerHandler.RegisterRoutes(http.DefaultServeMux)

	checksHandler := pkgchecks.NewHandler(dsMgr)
	checksHandler.RegisterRoutes(http.DefaultServeMux)

	auditHandler := pkgaudit.NewHandler(auditStore)
	auditHandler.RegisterRoutes(http.DefaultServeMux)

	shellHandler := shell.NewHandler(authService)
	shellHandler.RegisterRoutes(http.DefaultServeMux)

	authService.RegisterRoutes(http.DefaultServeMux)

	registerAPIRoutes()

	http.HandleFunc("/api/system/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"version": buildVersion,
		})
	})

	http.HandleFunc("/", staticHandler(http.Dir("./web/static/")))

	if authService.Disabled {
		log.Println("[auth][SECURITY] AUTHENTICATION KILL SWITCH ACTIVE (dev build, " +
			"loopback-only). This binary must never run in production.")
	} else if authService.Store.Count() == 0 {
		log.Println("[auth] no users configured — first-boot setup screen will be shown")
	} else {
		log.Printf("[auth] enforcing (%d user(s) configured)", authService.Store.Count())
	}

	log.Printf("[datastores] %d datastore(s) configured", len(dsMgr.List()))

	port := ":8007"
	if p := os.Getenv("EBS_PORT"); p != "" {
		if p[0] != ':' {
			p = ":" + p
		}
		port = p
	}
	fmt.Printf("Eight.ly Backup Server %s starting on port %s\n", buildVersion, port)

	handler := securityHeaders(authService.Middleware(http.DefaultServeMux))
	srv := newHTTPServer(port, handler)
	cert, err := cfgstore.LoadServerCertificate()
	if err != nil {
		log.Fatal(err)
	}
	registerServerFingerprint(http.DefaultServeMux, cert)
	ln, err := net.Listen("tcp", port)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(srv.Serve(newProtocolListener(ln, cert, srv.ReadHeaderTimeout, 128, srv.ConnState)))
}

// newHTTPServer builds the inbound HTTP server with explicit timeouts (EBS-110).
// The default http.Server leaves every timeout at zero (infinite), which lets a
// slowloris client hold a connection open indefinitely by trickling request
// headers a byte at a time and exhaust the listener. We bound header reads
// tightly (ReadHeaderTimeout) since legitimate headers arrive in one burst, and
// cap idle keep-alive connections. ReadTimeout and WriteTimeout are generous so
// large, slow-but-legitimate backup uploads/downloads streaming through the
// reader/backup handlers aren't severed mid-transfer.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       6 * time.Hour,
		WriteTimeout:      6 * time.Hour,
		IdleTimeout:       120 * time.Second,
	}
	// EBS-124 / T1499_slowloris detection. The timeouts above PREVENT slowloris
	// (verified by timeouts_test.go), but a timed-out connection is torn down by
	// net/http with no app-layer trace, so the DoS attempt is invisible to the
	// SOC. ConnState observes the connection lifecycle and emits a SAMPLED
	// [SECURITY] net.timeout_drop when a connection is closed without ever having
	// completed a request — i.e. it entered StateActive (started a request) but
	// never reached StateIdle (finished one), or was closed straight from StateNew
	// having sent nothing. That is the slowloris signature. Sampling bounds the log
	// volume under a flood (one line per sampleEveryN drops + the first).
	srv.ConnState = newTimeoutDropTracker().connState
	return srv
}

// timeoutDropTracker tracks per-connection state to detect connections that are
// closed before completing a request (slowloris / header-trickle / idle-timeout
// drops) and emits a sampled [SECURITY] net.timeout_drop event (EBS-124).
type timeoutDropTracker struct {
	mu       sync.Mutex
	progress map[net.Conn]connProgress // connections that have started but not completed a request
	drops    uint64                    // count of timeout-drops observed, for sampling
}

// connProgress records what a connection has done so far.
type connProgress struct {
	active   bool // has entered StateActive (began reading a request)
	served   bool // has reached StateIdle at least once (completed a request)
	remoteIP string
}

// sampleEveryN: after the first drop, emit one net.timeout_drop line per this
// many drops so a flood of slow connections doesn't drown the journal while the
// attack still leaves a clear, ongoing trail.
const sampleEveryN = 50

func newTimeoutDropTracker() *timeoutDropTracker {
	return &timeoutDropTracker{progress: make(map[net.Conn]connProgress)}
}

// connState is the http.Server.ConnState hook. It is called for every state
// transition of every connection and must be cheap and non-blocking.
func (t *timeoutDropTracker) connState(c net.Conn, state http.ConnState) {
	if state == http.StateActive {
		firstRequestActive(c)
	}
	c = physicalConn(c)
	t.mu.Lock()
	defer t.mu.Unlock()
	switch state {
	case http.StateNew:
		t.progress[c] = connProgress{remoteIP: hostOnly(c.RemoteAddr())}
	case http.StateActive:
		p := t.progress[c]
		p.active = true
		t.progress[c] = p
	case http.StateIdle:
		// A request completed; the connection is now reusable. Clear the
		// in-flight flag so a subsequent clean close is not mis-flagged.
		p := t.progress[c]
		p.served = true
		p.active = false
		t.progress[c] = p
	case http.StateClosed, http.StateHijacked:
		p, tracked := t.progress[c]
		delete(t.progress, c)
		if !tracked {
			return
		}
		// A drop worth flagging: the connection was closed while a request was
		// in flight (active, never completed) OR it was closed straight from
		// StateNew having never served or started anything (pure idle/connect
		// trickle). A connection that served at least one request and closed from
		// idle is a normal keep-alive teardown — not a drop.
		if state == http.StateClosed && (p.active || !p.served) {
			n := t.drops
			t.drops++
			if n == 0 || n%sampleEveryN == 0 {
				log.Printf("[SECURITY] net.timeout_drop ip=%s total_drops=%d reason=%q",
					p.remoteIP, t.drops, "connection closed before completing a request (slowloris/timeout)")
			}
		}
	}
}

// hostOnly strips the port from a net.Addr's string form, best-effort.
func hostOnly(a net.Addr) string {
	if a == nil {
		return "unknown"
	}
	s := a.String()
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

// securityHeaders wraps the mux to set HTTP response security headers on every
// response (SA-010). The CSP is restrictive but allows the SPA's own assets:
// scripts/styles from 'self', inline styles (Vite/Tailwind inject some), images
// and fonts from 'self' + data:, and connections to 'self' (same-origin API and
// the WebSocket shell). 'frame-ancestors none' + X-Frame-Options DENY block
// clickjacking. HSTS is only emitted when the request arrived over TLS so plain
// HTTP/dev isn't pinned to HTTPS.
func securityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; " +
		"script-src 'self'; " +
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
		"font-src 'self' data: https://fonts.gstatic.com; " +
		"img-src 'self' data: blob:; " +
		"connect-src 'self' ws: wss:; " +
		"object-src 'none'; " +
		"base-uri 'self'; " +
		"frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", csp)
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if isHTTPSRequest(r) {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// requireSignedManifestsEnabled reports whether EBS_REQUIRE_SIGNED_MANIFESTS
// requests strict manifest-signature mode (EBS-126). Truthy values: 1, true,
// yes, on (case-insensitive); anything else (including unset) is off.
func requireSignedManifestsEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("EBS_REQUIRE_SIGNED_MANIFESTS"))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// isHTTPSRequest reports whether the request reached us over TLS, directly or
// via a TLS-terminating proxy (Cloudflare tunnel sets X-Forwarded-Proto).
func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// staticHandler serves the built SPA and its static assets from dir. It maps
// unknown paths to the SPA index ("/") for client-side routing, and — the
// ENT-2 fix — refuses to render a directory index: any path that resolves to a
// directory (e.g. /assets/ or /.well-known/) is rewritten to "/" instead of
// being handed to http.FileServer, which would otherwise emit an HTML listing
// that leaks chunk filenames. Real files (including /.well-known/security.txt)
// are unaffected and still serve.
func staticHandler(staticDir http.Dir) http.HandlerFunc {
	fileServer := http.FileServer(staticDir)
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			requested := strings.TrimPrefix(r.URL.Path, "/")
			if requested != "" {
				f, err := staticDir.Open(requested)
				if err != nil {
					// Unknown path: hand to the SPA so client routing works.
					r.URL.Path = "/"
				} else {
					if info, serr := f.Stat(); serr == nil && info.IsDir() {
						r.URL.Path = "/"
					}
					f.Close()
				}
			}
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		} else if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		fileServer.ServeHTTP(w, r)
	}
}
