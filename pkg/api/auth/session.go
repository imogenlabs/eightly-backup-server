package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const DefaultSecretPath = "/etc/eightly-backup/auth-secret"
const CookieName = "ebs_session"

// DefaultTTL is the session lifetime. Shortened from 12h to 8h (a single
// working day) so a leaked cookie has a smaller window even before explicit
// revocation kicks in (SA-018).
const DefaultTTL = 8 * time.Hour

type SessionManager struct {
	secret []byte
	ttl    time.Duration
}

type sessionPayload struct {
	UserID  string `json:"u"`
	Ver     int    `json:"v"`
	Issued  int64  `json:"i"`
	Expires int64  `json:"e"`
	Nonce   string `json:"n"`
}

func NewSessionManager(secretPath string, ttl time.Duration) (*SessionManager, error) {
	if secretPath == "" {
		secretPath = DefaultSecretPath
	}
	if ttl == 0 {
		ttl = DefaultTTL
	}
	secret, err := loadOrCreateSecret(secretPath)
	if err != nil {
		return nil, err
	}
	return &SessionManager{secret: secret, ttl: ttl}, nil
}

func loadOrCreateSecret(path string) ([]byte, error) {
	if data, err := os.ReadFile(path); err == nil {
		if decoded, err := hex.DecodeString(strings.TrimSpace(string(data))); err == nil && len(decoded) >= 32 {
			return decoded, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(secret)), 0600); err != nil {
		return nil, err
	}
	return secret, nil
}

func (m *SessionManager) sign(payload []byte) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + hex.EncodeToString(mac.Sum(nil))
}

func (m *SessionManager) verify(cookie string) (string, int, error) {
	parts := strings.SplitN(cookie, ".", 2)
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid session")
	}
	payloadB64, sigHex := parts[0], parts[1]
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", 0, fmt.Errorf("invalid session")
	}
	wantMac := hmac.New(sha256.New, m.secret)
	wantMac.Write(payload)
	expected := hex.EncodeToString(wantMac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(sigHex)) {
		return "", 0, fmt.Errorf("invalid session")
	}
	var p sessionPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return "", 0, fmt.Errorf("invalid session")
	}
	if time.Now().Unix() > p.Expires {
		return "", 0, fmt.Errorf("session expired")
	}
	return p.UserID, p.Ver, nil
}

func (m *SessionManager) Issue(w http.ResponseWriter, r *http.Request, userID string, tokenVersion int) error {
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	now := time.Now()
	p := sessionPayload{
		UserID:  userID,
		Ver:     tokenVersion,
		Issued:  now.Unix(),
		Expires: now.Add(m.ttl).Unix(),
		Nonce:   hex.EncodeToString(nonce),
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return err
	}
	cookie := &http.Cookie{
		Name:     CookieName,
		Value:    m.sign(payload),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPS(r),
		Expires:  now.Add(m.ttl),
	}
	http.SetCookie(w, cookie)
	return nil
}

func (m *SessionManager) Clear(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPS(r),
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

// UserIDFromRequest returns the user ID and the token version embedded in the
// request's session cookie. An empty user ID means no valid cookie. The caller
// (middleware) compares the returned version against the user's current
// TokenVersion to enforce revocation (SA-018).
func (m *SessionManager) UserIDFromRequest(r *http.Request) (string, int) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return "", 0
	}
	id, ver, err := m.verify(c.Value)
	if err != nil {
		return "", 0
	}
	return id, ver
}

// InspectRequestCookie classifies the request's session cookie for detection
// purposes. It returns whether a non-empty session cookie was PRESENT and, if so,
// whether it verified. A present-but-failed cookie (bad HMAC signature, malformed
// payload, or expired) is the T1606 forgery/replay signal: the caller (middleware)
// can emit a distinct security event for it instead of folding it into the
// no-cookie anonymous path. This never changes control flow — verify() is the
// authority for actual authentication; this only adds observability. (EBS-122)
func (m *SessionManager) InspectRequestCookie(r *http.Request) (present, valid bool) {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return false, false
	}
	if _, _, err := m.verify(c.Value); err != nil {
		return true, false
	}
	return true, true
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}
