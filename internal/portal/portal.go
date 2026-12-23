// Package portal is munnel's self-service web portal. A developer signs in
// with Google, which works only for Google Workspace accounts of the allowed
// domains. They then mint their own signed tunnel token and see the tunnels
// their tokens have open.
//
// The portal stores nothing. A token is an ordinary signed token (package
// token) with an `own` claim naming the account. Its subdomain rules are
// the self-service enrollment endpoint's: any free name, or one chosen name,
// first come first served, never an operator-reserved name. Sessions and
// sign-in state live in signed, host-only cookies.
//
// The portal is served on the apex domain. Every tunnel subdomain is
// same-site with it and runs code the portal does not control. That is why
// the cookies are __Host- prefixed over https, and why every state-changing
// POST must come from the portal's own origin and echo the session's CSRF
// token.
package portal

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mtufekci/munnel/internal/proto"
	"github.com/mtufekci/munnel/internal/server"
	"github.com/mtufekci/munnel/internal/token"
)

// Portal paths, all on the apex domain.
const (
	pathApp      = "/app"
	pathToken    = "/app/token"
	pathLogin    = "/login"
	pathCallback = "/auth/callback"
	pathLogout   = "/logout"
	pathInstall  = "/install.sh"
	pathDownload = "/download/" // + client file name
)

// Token lifetimes offered by the mint form. Nothing else is accepted, so 90
// days is the cap.
var ttlChoices = []struct {
	Value string
	Label string
	TTL   time.Duration
}{
	{"7d", "7 days", 7 * 24 * time.Hour},
	{"30d", "30 days", 30 * 24 * time.Hour},
	{"90d", "90 days", 90 * 24 * time.Hour},
}

const defaultTTLChoice = "30d"

// Tunnel is one live tunnel shown on the dashboard.
type Tunnel = server.TunnelInfo

// Config configures a Portal.
type Config struct {
	// BaseURL is the portal's public origin, e.g. "https://tunnels.example.com".
	// The OAuth redirect URI (BaseURL + "/auth/callback") and the Origin check
	// come from it, never from the request's Host header. An https BaseURL
	// turns on Secure, __Host- cookies.
	BaseURL string

	ClientID     string // Google OAuth client ID (a "Web application" client)
	ClientSecret string
	// AllowedDomains are the email and Workspace domains that may sign in,
	// e.g. ["example.com"].
	AllowedDomains []string

	// Key signs the portal's cookies. Empty: a random key per process, so a
	// restart signs everyone out.
	Key []byte

	// Mint signs a token (the server's Authenticator.Mint).
	Mint func(token.MintOpts) (string, error)
	// IsReserved reports operator-reserved names, which the portal never
	// mints a token for.
	IsReserved func(name string) bool
	// Tunnels lists every live tunnel (the server's Tunnels). The dashboard
	// shows the signed-in account's own ones apart, with their client
	// address, and everyone's without it.
	Tunnels func() []Tunnel
	// TunnelURL is the public URL of tunnel name.
	TunnelURL func(name string) string

	// ConnectAddr is the control address shown in the setup commands, e.g.
	// "tunnels.example.com:7002"; ConnectTLS adds --tls / tls=true.
	ConnectAddr string
	ConnectTLS  bool

	// DownloadsDir holds the prebuilt clients (munnel-<os>-<arch>[.exe]),
	// served at /download/<name> and fetched by /install.sh. Both are public:
	// they hold no secret, and a terminal running the installer has no
	// session. "" = no downloads and no installer.
	DownloadsDir string

	SessionTTL time.Duration // default 12h

	AuthURL    string       // default GoogleAuthURL
	TokenURL   string       // default GoogleTokenURL
	HTTPClient *http.Client // default: 10s timeout
	Logger     *log.Logger
}

// Portal serves the sign-in portal. Create it with New.
type Portal struct {
	cfg          Config
	domains      map[string]bool
	redirectURI  string
	secure       bool
	cookiePrefix string
}

// New validates cfg and returns a Portal.
func New(cfg Config) (*Portal, error) {
	cfg.BaseURL = strings.TrimRight(strings.ToLower(strings.TrimSpace(cfg.BaseURL)), "/")
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" ||
		strings.ContainsAny(cfg.BaseURL, "'\"\\ \t\n$`") {
		return nil, fmt.Errorf("portal: base URL %q must be an origin like https://tunnels.example.com", cfg.BaseURL)
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("portal: a Google client ID and client secret are required")
	}
	domains := map[string]bool{}
	var list []string
	for _, d := range cfg.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if strings.ContainsAny(d, "@/ ") || !strings.Contains(d, ".") {
			return nil, fmt.Errorf("portal: %q is not a domain (want e.g. example.com)", d)
		}
		if !domains[d] {
			domains[d] = true
			list = append(list, d)
		}
	}
	if len(list) == 0 {
		return nil, errors.New("portal: no allowed sign-in domains")
	}
	cfg.AllowedDomains = list
	if cfg.Mint == nil || cfg.IsReserved == nil || cfg.Tunnels == nil || cfg.TunnelURL == nil {
		return nil, errors.New("portal: Mint, IsReserved, Tunnels and TunnelURL are required")
	}
	if cfg.ConnectAddr == "" || strings.ContainsAny(cfg.ConnectAddr, "'\"\\ \t\n$`") {
		return nil, fmt.Errorf("portal: connect address %q must be a plain host:port", cfg.ConnectAddr)
	}
	if len(cfg.Key) == 0 {
		cfg.Key = []byte(randomString(32))
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 12 * time.Hour
	}
	if cfg.AuthURL == "" {
		cfg.AuthURL = GoogleAuthURL
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = GoogleTokenURL
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stderr, "", log.LstdFlags)
	}
	p := &Portal{
		cfg:         cfg,
		domains:     domains,
		redirectURI: cfg.BaseURL + pathCallback,
		secure:      u.Scheme == "https",
	}
	if p.secure {
		p.cookiePrefix = "__Host-"
	}
	return p, nil
}

// RedirectURI is the address to register as an authorized redirect URI on
// the Google OAuth client.
func (p *Portal) RedirectURI() string { return p.redirectURI }

// Handles reports whether path is one of the portal's.
func (p *Portal) Handles(path string) bool {
	switch path {
	case pathApp, pathToken, pathLogin, pathCallback, pathLogout, pathInstall:
		return true
	}
	return strings.HasPrefix(path, pathDownload)
}

// ServeHTTP serves the portal paths. The server calls it only for the apex
// host.
func (p *Portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	// Not no-referrer: under it browsers send "Origin: null" on the portal's
	// own form POSTs, which sameOrigin refuses.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

	switch {
	case r.URL.Path == pathInstall:
		p.onlyMethod(w, r, http.MethodGet, p.handleInstallScript)
		return
	case strings.HasPrefix(r.URL.Path, pathDownload):
		p.onlyMethod(w, r, http.MethodGet, p.handleDownload)
		return
	}
	switch r.URL.Path {
	case pathApp:
		p.onlyMethod(w, r, http.MethodGet, p.handleApp)
	case pathToken:
		p.onlyMethod(w, r, http.MethodPost, p.handleMint)
	case pathLogin:
		p.onlyMethod(w, r, http.MethodGet, p.handleLogin)
	case pathCallback:
		p.onlyMethod(w, r, http.MethodGet, p.handleCallback)
	case pathLogout:
		p.onlyMethod(w, r, http.MethodPost, p.handleLogout)
	default:
		http.NotFound(w, r)
	}
}

func (p *Portal) onlyMethod(w http.ResponseWriter, r *http.Request, method string, h http.HandlerFunc) {
	if r.Method != method && !(method == http.MethodGet && r.Method == http.MethodHead) {
		w.Header().Set("Allow", method)
		p.renderMessage(w, http.StatusMethodNotAllowed, "Method not allowed", "", false)
		return
	}
	h(w, r)
}

// handleLogin starts a sign-in: a fresh state, nonce and PKCE verifier go
// into the OAuth cookie, and the browser goes to Google.
func (p *Portal) handleLogin(w http.ResponseWriter, r *http.Request) {
	st := oauthState{
		State:    randomString(24),
		Nonce:    randomString(24),
		Verifier: randomString(32),
		Exp:      time.Now().Add(10 * time.Minute).Unix(),
	}
	p.setCookie(w, p.oauthCookie(), p.seal(purposeOAuth, st), 10*time.Minute)
	http.Redirect(w, r, p.authCodeURL(st.State, st.Nonce, st.Verifier), http.StatusFound)
}

// handleCallback finishes a sign-in: the state must match this browser's
// OAuth cookie, the code is exchanged server to server, and the ID token's
// account must pass allowedAccount before a session is set.
func (p *Portal) handleCallback(w http.ResponseWriter, r *http.Request) {
	var st oauthState
	c, err := r.Cookie(p.oauthCookie())
	if err == nil {
		err = p.open(purposeOAuth, c.Value, &st)
	}
	p.clearCookie(w, p.oauthCookie()) // one attempt per cookie
	if err != nil || time.Now().Unix() > st.Exp {
		p.renderMessage(w, http.StatusBadRequest, "Sign-in expired", "That sign-in attempt is no longer valid. Start again.", true)
		return
	}
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(st.State)) != 1 {
		p.renderMessage(w, http.StatusBadRequest, "Sign-in failed", "The sign-in response does not belong to this browser. Start again.", true)
		return
	}
	if e := q.Get("error"); e != "" {
		p.renderMessage(w, http.StatusUnauthorized, "Sign-in cancelled", "Google did not sign you in ("+e+").", true)
		return
	}
	code := q.Get("code")
	if code == "" {
		p.renderMessage(w, http.StatusBadRequest, "Sign-in failed", "Google sent no authorization code. Start again.", true)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	raw, err := p.exchange(ctx, code, st.Verifier)
	if err != nil {
		p.cfg.Logger.Printf("portal: sign-in failed: %v", err)
		p.renderMessage(w, http.StatusBadGateway, "Sign-in failed", "Could not complete the sign-in with Google. Try again.", true)
		return
	}
	id, err := p.verifyIDToken(raw, st.Nonce, time.Now())
	if err != nil {
		var na errNotAllowed
		if errors.As(err, &na) {
			p.cfg.Logger.Printf("portal: sign-in refused: %v", err)
			p.renderMessage(w, http.StatusForbidden, "Not allowed", na.msg, true)
			return
		}
		p.cfg.Logger.Printf("portal: sign-in failed: %v", err)
		p.renderMessage(w, http.StatusBadGateway, "Sign-in failed", "Google's answer did not check out. Try again.", true)
		return
	}

	s := session{Email: id.Email, Name: id.Name, CSRF: randomString(24), Exp: time.Now().Add(p.cfg.SessionTTL).Unix()}
	p.setCookie(w, p.sessionCookie(), p.seal(purposeSession, s), p.cfg.SessionTTL)
	p.cfg.Logger.Printf("portal: signed in %s remote=%s", id.Email, r.RemoteAddr)
	http.Redirect(w, r, pathApp, http.StatusSeeOther)
}

// handleApp renders the dashboard, or sends a signed-out browser to sign in.
func (p *Portal) handleApp(w http.ResponseWriter, r *http.Request) {
	s, ok := p.currentSession(r)
	if !ok {
		http.Redirect(w, r, pathLogin, http.StatusFound)
		return
	}
	p.renderApp(w, http.StatusOK, s, "", "")
}

// handleMint mints a token for the signed-in account and shows it once.
func (p *Portal) handleMint(w http.ResponseWriter, r *http.Request) {
	s, ok := p.checkPost(w, r)
	if !ok {
		return
	}
	name := proto.NormalizeSubdomain(r.PostFormValue("name"))
	ttlValue := r.PostFormValue("ttl")
	var ttl time.Duration
	for _, c := range ttlChoices {
		if c.Value == ttlValue {
			ttl = c.TTL
		}
	}
	switch {
	case ttl == 0:
		p.renderApp(w, http.StatusBadRequest, s, name, "Pick one of the offered lifetimes.")
		return
	case name != "" && !proto.ValidSubdomain(name):
		p.renderApp(w, http.StatusBadRequest, s, name, "A name is lowercase letters, digits and hyphens, at most 63 characters, not starting or ending with a hyphen.")
		return
	case name == "www":
		p.renderApp(w, http.StatusBadRequest, s, name, `"www" is the landing page, not a tunnel name.`)
		return
	case name != "" && p.cfg.IsReserved(name):
		p.renderApp(w, http.StatusForbidden, s, name, fmt.Sprintf("%q is reserved by the operator.", name))
		return
	}

	tok, err := p.cfg.Mint(token.MintOpts{Sub: name, TTL: ttl, Own: s.Email})
	if err != nil {
		p.cfg.Logger.Printf("portal: mint for %s failed: %v", s.Email, err)
		p.renderApp(w, http.StatusInternalServerError, s, name, "The server could not sign a token.")
		return
	}
	id := token.IDOf(tok)
	expires := time.Now().Add(ttl).UTC()
	p.cfg.Logger.Printf("portal: token minted id=%s own=%s sub=%q ttl=%s remote=%s", id, s.Email, name, ttl, r.RemoteAddr)
	p.renderToken(w, s, tokenPage{Token: tok, ID: id, Name: name, Expires: expires})
}

// handleLogout ends the session.
func (p *Portal) handleLogout(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.checkPost(w, r); !ok {
		return
	}
	p.clearCookie(w, p.sessionCookie())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// checkPost admits a state-changing POST only from the portal's own origin,
// with a valid session, echoing that session's CSRF token. SameSite cannot
// do this job: a page on any tunnel subdomain is same-site with the portal.
func (p *Portal) checkPost(w http.ResponseWriter, r *http.Request) (session, bool) {
	if !p.sameOrigin(r) {
		p.renderMessage(w, http.StatusForbidden, "Refused", "This request did not come from the portal.", false)
		return session{}, false
	}
	s, ok := p.currentSession(r)
	if !ok {
		p.renderMessage(w, http.StatusUnauthorized, "Signed out", "Your session has ended. Sign in again.", true)
		return session{}, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		p.renderMessage(w, http.StatusBadRequest, "Bad request", "The form could not be read.", false)
		return session{}, false
	}
	if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.CSRF)) != 1 {
		p.renderMessage(w, http.StatusForbidden, "Refused", "This form is out of date. Reload the page and try again.", false)
		return session{}, false
	}
	return s, true
}

// sameOrigin requires the Origin header to be the portal's origin. Browsers
// send Origin on every POST; without it, Sec-Fetch-Site must not say the
// request is cross-origin. A client that sends neither is no browser, so it
// has no victim's cookies to abuse, and the CSRF token still applies.
func (p *Portal) sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		return strings.EqualFold(strings.TrimRight(o, "/"), p.cfg.BaseURL)
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin":
		return true
	}
	return false
}
