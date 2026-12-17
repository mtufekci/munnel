package portal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Cookie purposes: each signed value is bound to the cookie it was made
// for, so an OAuth-state value can never be replayed as a session.
const (
	purposeSession = "munnel-portal-session"
	purposeOAuth   = "munnel-portal-oauth"
	sealPrefix     = "p1."
)

var errBadCookie = errors.New("portal: invalid cookie")

// session is the signed-in state in the session cookie.
type session struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
	CSRF  string `json:"csrf"` // echoed by every form; see checkCSRF
	Exp   int64  `json:"exp"`
}

// oauthState carries one sign-in attempt from /login to /auth/callback.
type oauthState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"` // PKCE code verifier
	Exp      int64  `json:"exp"`
}

// seal signs v for purpose: p1.<b64(json)>.<b64(hmac(key, purpose NUL json))>.
// The purpose prefix keeps these values apart from every other HMAC value
// munnel makes, the forward-auth session cookie among them.
func (p *Portal) seal(purpose string, v any) string {
	payload, _ := json.Marshal(v)
	return sealPrefix + b64(payload) + "." + b64(p.mac(purpose, payload))
}

// open verifies a sealed value for purpose and decodes it into v.
func (p *Portal) open(purpose, val string, v any) error {
	body, ok := strings.CutPrefix(val, sealPrefix)
	if !ok {
		return errBadCookie
	}
	enc, sigEnc, ok := strings.Cut(body, ".")
	if !ok {
		return errBadCookie
	}
	payload, err := b64d(enc)
	if err != nil {
		return errBadCookie
	}
	sig, err := b64d(sigEnc)
	if err != nil || !hmac.Equal(sig, p.mac(purpose, payload)) {
		return errBadCookie
	}
	if json.Unmarshal(payload, v) != nil {
		return errBadCookie
	}
	return nil
}

func (p *Portal) mac(purpose string, payload []byte) []byte {
	m := hmac.New(sha256.New, p.cfg.Key)
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write(payload)
	return m.Sum(nil)
}

// Cookie names. Over https they carry the __Host- prefix: the browser then
// accepts them only from the apex itself (Secure, Path=/, no Domain), so a
// tunnel subdomain, which serves whatever a developer runs, can neither
// read them nor plant its own (cookie tossing). SameSite does not help
// here: every tunnel subdomain is same-site with the apex.
func (p *Portal) sessionCookie() string { return p.cookiePrefix + "munnel_portal" }
func (p *Portal) oauthCookie() string   { return p.cookiePrefix + "munnel_oauth" }

func (p *Portal) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   p.secure,
		// Lax, not Strict: the OAuth cookie must ride along on Google's
		// top-level redirect back to /auth/callback.
		SameSite: http.SameSiteLaxMode,
	})
}

func (p *Portal) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: p.secure, SameSite: http.SameSiteLaxMode,
	})
}

// currentSession returns the request's valid session, if any.
func (p *Portal) currentSession(r *http.Request) (session, bool) {
	c, err := r.Cookie(p.sessionCookie())
	if err != nil {
		return session{}, false
	}
	var s session
	if p.open(purposeSession, c.Value, &s) != nil || s.Email == "" || s.CSRF == "" {
		return session{}, false
	}
	if time.Now().Unix() > s.Exp {
		return session{}, false
	}
	return s, true
}

// randomString returns n random bytes, base64url-encoded.
func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("portal: crypto/rand failed: " + err.Error())
	}
	return b64(b)
}

func b64(b []byte) string           { return base64.RawURLEncoding.EncodeToString(b) }
func b64d(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
