// Package apierr centralizes HTTP error responses so internal error detail
// (filesystem paths, wrapped OS errors, config-manager internals) is logged
// server-side but never echoed to the client. Before this, ~30 admin-route
// handlers passed err.Error() straight into the response body, disclosing
// absolute server paths and other implementation detail (EBS-127 / EBS-128).
package apierr

import (
	"encoding/json"
	"log"
	"net/http"
)

// WriteError writes the sanitized publicMsg to the client at the given status
// code (in the standard {success:false, error:...} envelope) and, if detail is
// non-nil, logs the real error server-side with the route for triage. The
// client never sees detail.
//
// publicMsg must be a fixed, caller-authored string — never err.Error(). That
// is the whole point: the public surface is decided at the call site, the
// internals stay in the log.
func WriteError(w http.ResponseWriter, r *http.Request, code int, publicMsg string, detail error) {
	if detail != nil {
		method, path := "-", "-"
		if r != nil {
			method, path = r.Method, r.URL.Path
		}
		log.Printf("[api] %s %s -> %d: %v", method, path, code, detail)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   publicMsg,
	})
}
