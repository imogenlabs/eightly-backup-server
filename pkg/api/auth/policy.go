package auth

import (
	"net/http"
	"sort"
	"strings"
)

// Access levels for the central authorization policy. Higher value = more
// privilege required.
type access int

const (
	// accessUnknown means no rule matched. Treated as default-DENY for /api/
	// routes so new endpoints fail closed (SA-001).
	accessUnknown access = iota
	// accessPublic: no authentication required.
	accessPublic
	// accessUser: any authenticated user. Object-level ownership (e.g. which
	// datastore) is enforced separately inside the data-path handlers (SA-002).
	accessUser
	// accessAdmin: caller must have role "admin".
	accessAdmin
)

// rule maps a (method, path-prefix) pair to a required access level. An empty
// Method matches every HTTP method. Rules are matched longest-prefix-first so a
// more specific rule (e.g. "POST /api/datastores") wins over a broader one
// (e.g. "/api/datastores/").
type rule struct {
	Method string
	Prefix string
	Exact  bool // Prefix must equal the path exactly, not just be a prefix.
	Level  access
}

// policyRules is the single source of truth for per-endpoint authorization.
// Default-DENY: any /api/ path with no matching rule is rejected (admin-only
// fallthrough would be too permissive; an unmatched route is a bug, so deny).
//
// Admin-class routes — config, ACL tokens/permissions, agent enroll-tokens,
// certificates, datastore create/delete/maintenance, node introspection
// writes, user management — require role "admin". Data-path reads (reader,
// datastore list/get, backup sessions) are allowed for any authenticated user
// and gated to owned datastores inside the handlers.
var policyRules = buildPolicy()

func buildPolicy() []rule {
	rules := []rule{
		// --- Public (unauthenticated) ---
		{Method: "", Prefix: "/health", Level: accessPublic},
		{Method: "", Prefix: "/api/health", Exact: true, Level: accessPublic},
		{Method: "", Prefix: "/api/auth/login", Level: accessPublic},
		{Method: "", Prefix: "/api/auth/setup", Level: accessPublic},
		{Method: "", Prefix: "/api/auth/status", Level: accessPublic},
		{Method: "", Prefix: "/api/agents/enroll", Exact: true, Level: accessPublic}, // token-gated exchange

		// --- Authenticated, self-service ---
		// Logout is authenticated, not public: routing it through the user tier
		// runs the CSRF double-submit gate (the public tier short-circuits before
		// the CSRF check), so a cross-origin forced-logout is rejected (EBS-119).
		{Method: "", Prefix: "/api/auth/logout", Level: accessUser},
		{Method: "", Prefix: "/api/auth/me", Level: accessUser},
		{Method: "", Prefix: "/api/auth/change-password", Level: accessUser},
		{Method: "", Prefix: "/api/system/version", Level: accessUser},
		{Method: "", Prefix: "/api/tasks", Level: accessUser},

		// --- User management: admin only ---
		{Method: "", Prefix: "/api/users", Level: accessAdmin},

		// --- Data path: any authenticated user; per-datastore ownership is
		//     enforced inside the handlers (SA-002). ---
		{Method: "", Prefix: "/api/reader/", Level: accessUser},
		{Method: "", Prefix: "/api/backup", Level: accessUser},
		{Method: http.MethodGet, Prefix: "/api/checks/", Level: accessUser},
		{Method: http.MethodPost, Prefix: "/api/checks/", Level: accessUser},
		{Method: http.MethodGet, Prefix: "/api/readiness/", Level: accessUser},

		// Datastores: list/read for any user (filtered to owned), but create,
		// delete and all maintenance operations are admin-only.
		{Method: http.MethodGet, Prefix: "/api/datastores", Exact: true, Level: accessUser},
		{Method: http.MethodPost, Prefix: "/api/datastores", Exact: true, Level: accessAdmin},
		{Method: http.MethodGet, Prefix: "/api/datastores/probe", Exact: true, Level: accessAdmin},
		{Method: http.MethodGet, Prefix: "/api/datastores/", Level: accessUser},
		// Mutating/maintenance verbs on a datastore require admin.
		{Method: http.MethodPost, Prefix: "/api/datastores/", Level: accessAdmin},
		{Method: http.MethodPut, Prefix: "/api/datastores/", Level: accessAdmin},
		{Method: http.MethodDelete, Prefix: "/api/datastores/", Level: accessAdmin},

		// --- Admin-class: config, ACL, agent tokens, certificates ---
		{Method: "", Prefix: "/api/config/", Level: accessAdmin},
		{Method: "", Prefix: "/api/agents/enroll-tokens", Level: accessAdmin},

		// --- Security audit store (EBS-125): the tamper-evident security event
		//     log and its chain verifier are recon-sensitive (they reveal who
		//     probed what) and admin-only. ---
		{Method: "", Prefix: "/api/audit/", Level: accessAdmin},

		// --- Node introspection: admin-only (reads AND writes). The status,
		//     disks, directories, zfs/*, notes and chunk-stats endpoints expose
		//     host topology and are host-recon surface, so non-admins are denied
		//     entirely — there is no operator role (SA-019). ---
		{Method: "", Prefix: "/api/node/", Level: accessAdmin},

		// --- Admin root shell ---
		{Method: "", Prefix: "/api/shell/", Level: accessAdmin},
	}
	// Sort longest-prefix-first; for equal prefixes, method-specific rules
	// (non-empty Method) before the catch-all so they take precedence.
	sort.SliceStable(rules, func(i, j int) bool {
		if len(rules[i].Prefix) != len(rules[j].Prefix) {
			return len(rules[i].Prefix) > len(rules[j].Prefix)
		}
		return rules[i].Method != "" && rules[j].Method == ""
	})
	return rules
}

func (r rule) matches(method, path string) bool {
	if r.Method != "" && r.Method != method {
		return false
	}
	if r.Exact {
		return path == r.Prefix
	}
	if path == r.Prefix {
		return true
	}
	return strings.HasPrefix(path, r.Prefix)
}

// levelName renders an access level as a stable, greppable token for security
// log lines. Used by the middleware's anonymous-denial event so an analyst can
// see whether the probed route required a user or admin.
func levelName(a access) string {
	switch a {
	case accessPublic:
		return "public"
	case accessUser:
		return "user"
	case accessAdmin:
		return "admin"
	default:
		return "unknown"
	}
}

// requiredAccess returns the access level required for a request, and whether a
// rule matched. A non-/api/ path (static asset) is always public. An /api/ path
// with no matching rule returns (accessUnknown, false) → caller must deny.
func requiredAccess(method, path string) (access, bool) {
	if !strings.HasPrefix(path, "/api/") && path != "/metrics" {
		return accessPublic, true
	}
	for _, r := range policyRules {
		if r.matches(method, path) {
			return r.Level, true
		}
	}
	return accessUnknown, false
}
