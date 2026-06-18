package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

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
	"github.com/imogenlabs/eightly-backup-server/pkg/api/auth"
	pkgbackup "github.com/imogenlabs/eightly-backup-server/pkg/api/backup"
	pkgcfg "github.com/imogenlabs/eightly-backup-server/pkg/api/config"
	pkgds "github.com/imogenlabs/eightly-backup-server/pkg/api/datastore"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/health"
	"github.com/imogenlabs/eightly-backup-server/pkg/api/node"
	pkgreader "github.com/imogenlabs/eightly-backup-server/pkg/api/reader"
)

var buildVersion = "dev"

func main() {
	platform.BuildVersion = buildVersion

	authService, err := auth.NewService(
		os.Getenv("EBS_USERS_PATH"),
		os.Getenv("EBS_AUTH_SECRET_PATH"),
	)
	if err != nil {
		log.Fatalf("auth service init failed: %v", err)
	}

	healthHandler := health.NewHandler()
	healthHandler.RegisterRoutes(http.DefaultServeMux)

	dsMgr, err := ds.NewManager()
	if err != nil {
		log.Fatalf("datastore manager init failed: %v", err)
	}

	nodeHandler := node.NewHandler(dsMgr)
	nodeHandler.RegisterRoutes(http.DefaultServeMux)

	cfgMgr, err := cfgstore.NewManager()
	if err != nil {
		log.Fatalf("config manager init failed: %v", err)
	}

	// Allow programmatic/inter-server access via "Authorization: Bearer <token>"
	// using the hashed API tokens, alongside the cookie session.
	authService.TokenVerifier = func(bearer string) (string, string, bool) {
		return cfgMgr.VerifyAPIToken(bearer, time.Now())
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
	go scheduler.New(dsMgr, cfgMgr, sessionMgr).Start(context.Background())

	aclHandler := pkgacl.NewHandler(cfgMgr)
	aclHandler.RegisterRoutes(http.DefaultServeMux)

	agentsHandler := pkgagents.NewHandler(cfgMgr)
	agentsHandler.RegisterRoutes(http.DefaultServeMux)

	backupHandler := pkgbackup.NewHandler(sessionMgr, dsMgr)
	backupHandler.RegisterRoutes(http.DefaultServeMux)

	readerHandler := pkgreader.NewHandler(dsMgr)
	readerHandler.RegisterRoutes(http.DefaultServeMux)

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
	log.Fatal(srv.ListenAndServe())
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
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       6 * time.Hour,
		WriteTimeout:      6 * time.Hour,
		IdleTimeout:       120 * time.Second,
	}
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
