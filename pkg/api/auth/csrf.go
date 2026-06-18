package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"time"
)

// CSRFCookieName is the (deliberately non-HttpOnly) cookie holding the CSRF
// token. The SPA reads it and echoes it back in the CSRFHeader on every
// state-changing request — the classic double-submit-cookie pattern (SA-011).
const CSRFCookieName = "ebs_csrf"

// CSRFHeader is the request header the client must set to the CSRF token value.
const CSRFHeader = "X-CSRF-Token"

// isStateChanging reports whether a method mutates state and therefore needs
// CSRF protection. Safe methods (GET/HEAD/OPTIONS/TRACE) are exempt.
func isStateChanging(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// csrfValid reports whether a cookie-authenticated mutating request carries a
// matching CSRF token in both the cookie and the header (double submit). A
// cross-site attacker can forge the request and the browser will attach the
// session cookie, but cannot read the CSRF cookie to set the header — so the
// header/cookie pair won't match. Compared in constant time.
func csrfValid(r *http.Request) bool {
	c, err := r.Cookie(CSRFCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	hdr := r.Header.Get(CSRFHeader)
	if hdr == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(hdr)) == 1
}

// IssueCSRFCookie sets a fresh CSRF token cookie if the request doesn't already
// carry one. It is NOT HttpOnly (by design — the SPA must read it) but is still
// SameSite=Lax + Secure-under-TLS. Issued alongside the session so the very
// first authenticated page load has a token to submit. (SA-011)
func IssueCSRFCookie(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CSRFCookieName); err == nil && c.Value != "" {
		return
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    hex.EncodeToString(buf),
		Path:     "/",
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPS(r),
		Expires:  time.Now().Add(DefaultTTL),
	})
}
