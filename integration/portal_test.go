// Package integration: the sign-in portal (package portal) end to end.
//
// A fake Google stands in for accounts.google.com and oauth2.googleapis.com:
// it checks the code exchange (client secret, redirect URI, PKCE verifier)
// the way Google does and returns an ID token with the claims a test picks.
// Everything else is real: the server routes the apex to the portal, the
// portal mints a signed token, and a real tunnel client connects with it.
package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mtufekci/munnel/internal/client"
	"github.com/mtufekci/munnel/internal/portal"
	"github.com/mtufekci/munnel/internal/server"
	"github.com/mtufekci/munnel/internal/token"
)

var portalSigningKey = []byte("portal-test-signing-key")

const (
	fakeClientID     = "test-client.apps.googleusercontent.com"
	fakeClientSecret = "test-client-secret"
	companyDomain    = "momentouspay.com"
)

// fakeGoogle is the authorization server: /token redeems codes the test
// granted, once each, if the exchange carries the right client secret,
// redirect URI and PKCE verifier.
type fakeGoogle struct {
	srv         *httptest.Server
	redirectURI string

	mu        sync.Mutex
	grants    map[string]fakeGrant
	exchanges int
}

type fakeGrant struct {
	claims    map[string]any
	challenge string
}

func newFakeGoogle(t *testing.T, redirectURI string) *fakeGoogle {
	g := &fakeGoogle{redirectURI: redirectURI, grants: map[string]fakeGrant{}}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		g.mu.Lock()
		g.exchanges++
		grant, ok := g.grants[r.PostForm.Get("code")]
		delete(g.grants, r.PostForm.Get("code"))
		g.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		switch {
		case !ok,
			r.PostForm.Get("grant_type") != "authorization_code",
			r.PostForm.Get("client_id") != fakeClientID,
			r.PostForm.Get("client_secret") != fakeClientSecret,
			r.PostForm.Get("redirect_uri") != g.redirectURI,
			base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"id_token": fakeIDToken(grant.claims), "access_token": "unused"})
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGoogle) grant(code string, claims map[string]any, challenge string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.grants[code] = fakeGrant{claims: claims, challenge: challenge}
}

func (g *fakeGoogle) exchangeCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.exchanges
}

func fakeIDToken(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." + enc(claims) + "." + base64.RawURLEncoding.EncodeToString([]byte("sig"))
}

// portalSlot lets the test build the portal after the server has bound its
// proxy port (the portal's base URL carries that port).
type portalSlot struct{ p *portal.Portal }

func (s *portalSlot) Handles(path string) bool                         { return s.p.Handles(path) }
func (s *portalSlot) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.p.ServeHTTP(w, r) }

type portalEnv struct {
	srv       *server.Server
	base      string // http://localhost:<port>, the portal's origin
	proxyAddr string
	google    *fakeGoogle
}

// startPortal runs a server with the portal on, for momentouspay.com
// accounts, with "ops" reserved by the operator.
func startPortal(t *testing.T) *portalEnv {
	t.Helper()
	auth, err := server.NewAuthenticatorWith(server.AuthOptions{
		SigningKey: portalSigningKey,
		Reserved:   "ops tok_0123456789abcdef",
	})
	if err != nil {
		t.Fatal(err)
	}
	slot := &portalSlot{}
	quiet := log.New(io.Discard, "", 0)
	srv, err := server.New(server.Config{
		Domain:       "localhost",
		ControlAddr:  "127.0.0.1:0",
		ProxyAddr:    "127.0.0.1:0",
		PublicScheme: "http",
		Auth:         auth,
		Portal:       slot,
		Logger:       quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Bind(); err != nil {
		t.Fatal(err)
	}
	proxyAddr := srv.ProxyListener().Addr().String()
	_, port, _ := net.SplitHostPort(proxyAddr)
	base := "http://localhost:" + port
	g := newFakeGoogle(t, base+"/auth/callback")
	p, err := portal.New(portal.Config{
		BaseURL:        base,
		ClientID:       fakeClientID,
		ClientSecret:   fakeClientSecret,
		AllowedDomains: []string{companyDomain},
		Mint:           auth.Mint,
		IsReserved:     auth.IsReserved,
		TunnelURL:      srv.PublicURL,
		Tunnels: func(owner string) []portal.Tunnel {
			var out []portal.Tunnel
			for _, c := range srv.Registry().OwnedBy(owner) {
				out = append(out, portal.Tunnel{Name: c.Subdomain, URL: srv.PublicURL(c.Subdomain), Since: c.ConnectedAt, From: c.RemoteAddr})
			}
			return out
		},
		ConnectAddr: srv.ControlListener().Addr().String(),
		AuthURL:     g.srv.URL + "/auth",
		TokenURL:    g.srv.URL + "/token",
		Logger:      quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	slot.p = p
	ctx, cancel := context.WithCancel(context.Background())
	go srv.ListenAndServe(ctx)
	t.Cleanup(cancel)
	return &portalEnv{srv: srv, base: base, proxyAddr: proxyAddr, google: g}
}

// browser is a cookie-keeping client that does not follow redirects and
// sends every request, whatever its host (localhost, x.localhost), to the
// server's proxy port.
func (e *portalEnv) browser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar: jar,
		Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, e.proxyAddr)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
}

func get(t *testing.T, b *http.Client, u string) (*http.Response, string) {
	t.Helper()
	resp, err := b.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// companyClaims are the ID-token claims of a verified Workspace account.
func companyClaims(email string) map[string]any {
	return map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            fakeClientID,
		"exp":            time.Now().Add(time.Hour).Unix(),
		"iat":            time.Now().Unix(),
		"email":          email,
		"email_verified": true,
		"hd":             companyDomain,
		"name":           "Test User",
	}
}

// signIn runs /login, lets the fake Google sign in an account with claims
// (the nonce is filled in from the login redirect unless claims sets one),
// and returns the /auth/callback response.
func (e *portalEnv) signIn(t *testing.T, b *http.Client, claims map[string]any) (*http.Response, string) {
	t.Helper()
	resp, _ := get(t, b, e.base+"/login")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("/login: status %d, want 302", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != e.google.srv.URL+"/auth" {
		t.Fatalf("/login redirects to %s, want the auth endpoint", got)
	}
	if q.Get("redirect_uri") != e.base+"/auth/callback" || q.Get("client_id") != fakeClientID ||
		q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("/login auth request is incomplete: %v", q)
	}
	if _, set := claims["nonce"]; !set {
		claims["nonce"] = q.Get("nonce")
	}
	code := fmt.Sprintf("code-%d", time.Now().UnixNano())
	e.google.grant(code, claims, q.Get("code_challenge"))
	return get(t, b, e.base+"/auth/callback?"+url.Values{"state": {q.Get("state")}, "code": {code}}.Encode())
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
var tokenRE = regexp.MustCompile(`<textarea id="tok"[^>]*>([^<]+)</textarea>`)

// dashboard fetches /app and returns its body and CSRF token; it fails the
// test unless the browser is signed in.
func (e *portalEnv) dashboard(t *testing.T, b *http.Client) (body, csrf string) {
	t.Helper()
	resp, body := get(t, b, e.base+"/app")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/app: status %d, want 200 (signed in)", resp.StatusCode)
	}
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("/app has no CSRF field")
	}
	return body, html.UnescapeString(m[1])
}

// mint posts the token form with the given Origin header ("" = none) and
// returns the status and the minted token ("" if none was shown).
func (e *portalEnv) mint(t *testing.T, b *http.Client, origin string, form url.Values) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.base+"/app/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if m := tokenRE.FindStringSubmatch(string(body)); m != nil {
		return resp.StatusCode, html.UnescapeString(m[1])
	}
	return resp.StatusCode, ""
}

// signedOut reports whether the browser has no portal session.
func (e *portalEnv) signedOut(t *testing.T, b *http.Client) bool {
	t.Helper()
	resp, _ := get(t, b, e.base+"/app")
	return resp.StatusCode == http.StatusFound && resp.Header.Get("Location") == "/login"
}

func TestPortal_SignInMintAndTunnel(t *testing.T) {
	env := startPortal(t)
	local := localOK()
	defer local.Close()
	b := env.browser(t)

	if !env.signedOut(t, b) {
		t.Fatal("/app must send a signed-out browser to /login")
	}
	resp, _ := env.signIn(t, b, companyClaims("Alice@MomentousPay.com"))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/app" {
		t.Fatalf("callback: status %d → %q, want 303 → /app", resp.StatusCode, resp.Header.Get("Location"))
	}
	body, csrf := env.dashboard(t, b)
	if !strings.Contains(body, "alice@momentouspay.com") {
		t.Fatal("dashboard does not show the signed-in account")
	}

	status, tok := env.mint(t, b, env.base, url.Values{"csrf": {csrf}, "name": {"Alice-API"}, "ttl": {"30d"}})
	if status != http.StatusOK || tok == "" {
		t.Fatalf("mint: status %d, token %q", status, tok)
	}
	c, err := token.Parse(portalSigningKey, tok)
	if err != nil {
		t.Fatalf("minted token does not verify: %v", err)
	}
	if c.Sub != "alice-api" || c.Own != "alice@momentouspay.com" {
		t.Fatalf("claims sub=%q own=%q, want alice-api / alice@momentouspay.com", c.Sub, c.Own)
	}
	if life := time.Until(time.Unix(c.Exp, 0)); life > 30*24*time.Hour+time.Minute || life < 30*24*time.Hour-time.Hour {
		t.Fatalf("token lifetime %s, want 30 days", life)
	}

	// The token opens its tunnel, whatever name the client asks for.
	ok, sub, msg := tryConnect(t, client.Config{
		LocalPort: serverPort(t, local.URL), ServerAddr: env.srv.ControlListener().Addr().String(),
		Subdomain: "something-else", Token: tok,
	})
	if !ok || sub != "alice-api" {
		t.Fatalf("tunnel with the portal token: ok=%v sub=%q msg=%q, want alice-api", ok, sub, msg)
	}
	body, _ = env.dashboard(t, b)
	if !strings.Contains(body, ">alice-api</a>") {
		t.Fatal("dashboard does not list the live tunnel")
	}

	// Another account sees only its own tunnels.
	bob := env.browser(t)
	if resp, _ := env.signIn(t, bob, companyClaims("bob@momentouspay.com")); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob's sign-in: status %d", resp.StatusCode)
	}
	if body, _ := env.dashboard(t, bob); strings.Contains(body, "alice-api") {
		t.Fatal("bob's dashboard lists alice's tunnel")
	}

	// Signing out ends the session.
	_, csrf = env.dashboard(t, b)
	req, _ := http.NewRequest(http.MethodPost, env.base+"/logout", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", env.base)
	if resp, err := b.Do(req); err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: %v %v", resp, err)
	}
	if !env.signedOut(t, b) {
		t.Fatal("still signed in after logout")
	}
}

func TestPortal_AnyNameToken(t *testing.T) {
	env := startPortal(t)
	local := localOK()
	defer local.Close()
	b := env.browser(t)
	env.signIn(t, b, companyClaims("carol@momentouspay.com"))
	_, csrf := env.dashboard(t, b)

	status, tok := env.mint(t, b, env.base, url.Values{"csrf": {csrf}, "name": {""}, "ttl": {"7d"}})
	if status != http.StatusOK || tok == "" {
		t.Fatalf("mint: status %d", status)
	}
	if c, err := token.Parse(portalSigningKey, tok); err != nil || c.Sub != "" {
		t.Fatalf("token for any name: claims %+v err %v", c, err)
	}
	ok, sub, msg := tryConnect(t, client.Config{
		LocalPort: serverPort(t, local.URL), ServerAddr: env.srv.ControlListener().Addr().String(),
		Subdomain: "carol-demo", Token: tok,
	})
	if !ok || sub != "carol-demo" {
		t.Fatalf("ok=%v sub=%q msg=%q, want carol-demo", ok, sub, msg)
	}
	// An operator-reserved name stays out of reach.
	if ok, _, _ := connectSigned(t, env.srv, serverPort(t, local.URL), "ops", tok); ok {
		t.Fatal("a portal token claimed an operator-reserved name")
	}
}

func TestPortal_RefusesOtherAccounts(t *testing.T) {
	env := startPortal(t)
	cases := []struct {
		name  string
		claim func(map[string]any)
	}{
		{"consumer account on a company address (no hd)", func(c map[string]any) { delete(c, "hd") }},
		{"other Workspace", func(c map[string]any) { c["email"] = "eve@example.com"; c["hd"] = "example.com" }},
		{"suffix lookalike domain", func(c map[string]any) { c["email"] = "eve@evilmomentouspay.com"; c["hd"] = "evilmomentouspay.com" }},
		{"company hd, foreign email", func(c map[string]any) { c["email"] = "eve@example.com" }},
		{"company email, foreign hd", func(c map[string]any) { c["hd"] = "example.com" }},
		{"unverified email", func(c map[string]any) { c["email_verified"] = false }},
		{"issued for another client", func(c map[string]any) { c["aud"] = "other.apps.googleusercontent.com" }},
		{"not issued by Google", func(c map[string]any) { c["iss"] = "https://evil.example" }},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		{"nonce of another sign-in", func(c map[string]any) { c["nonce"] = "replayed" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := env.browser(t)
			claims := companyClaims("dave@momentouspay.com")
			tc.claim(claims)
			resp, _ := env.signIn(t, b, claims)
			if resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusOK {
				t.Fatalf("callback: status %d, want a refusal", resp.StatusCode)
			}
			if !env.signedOut(t, b) {
				t.Fatal("refused account got a session")
			}
		})
	}
}

func TestPortal_CallbackNeedsItsOwnState(t *testing.T) {
	env := startPortal(t)

	// A callback this browser never started (no OAuth cookie).
	b := env.browser(t)
	resp, _ := get(t, b, env.base+"/auth/callback?state=x&code=y")
	if resp.StatusCode != http.StatusBadRequest || !env.signedOut(t, b) {
		t.Fatalf("callback without a sign-in in progress: status %d", resp.StatusCode)
	}

	// A callback whose state is not this browser's: refused before any
	// code exchange.
	b = env.browser(t)
	get(t, b, env.base+"/login")
	before := env.google.exchangeCount()
	resp, _ = get(t, b, env.base+"/auth/callback?state=someone-elses&code=y")
	if resp.StatusCode != http.StatusBadRequest || !env.signedOut(t, b) {
		t.Fatalf("callback with a foreign state: status %d", resp.StatusCode)
	}
	if env.google.exchangeCount() != before {
		t.Fatal("a callback with a foreign state reached the token endpoint")
	}
}

func TestPortal_PostGuards(t *testing.T) {
	env := startPortal(t)
	b := env.browser(t)
	env.signIn(t, b, companyClaims("erin@momentouspay.com"))
	_, csrf := env.dashboard(t, b)
	form := url.Values{"csrf": {csrf}, "name": {"erin"}, "ttl": {"30d"}}
	_, port, _ := net.SplitHostPort(env.proxyAddr)

	// A page on a tunnel subdomain is same-site with the portal, so the
	// browser sends the session cookie; the Origin check must stop it.
	if status, tok := env.mint(t, b, "http://evil.localhost:"+port, form); status != http.StatusForbidden || tok != "" {
		t.Fatalf("cross-origin POST: status %d token %q, want 403 and none", status, tok)
	}
	if status, tok := env.mint(t, b, "null", form); status != http.StatusForbidden || tok != "" {
		t.Fatalf("POST with Origin null: status %d, want 403", status)
	}
	bad := url.Values{"csrf": {"not-the-token"}, "name": {"erin"}, "ttl": {"30d"}}
	if status, tok := env.mint(t, b, env.base, bad); status != http.StatusForbidden || tok != "" {
		t.Fatalf("POST with a wrong CSRF token: status %d, want 403", status)
	}
	if status, tok := env.mint(t, env.browser(t), env.base, form); status != http.StatusUnauthorized || tok != "" {
		t.Fatalf("POST without a session: status %d, want 401", status)
	}
	if status, tok := env.mint(t, b, env.base, form); status != http.StatusOK || tok == "" {
		t.Fatalf("same-origin POST with the CSRF token: status %d, want a token", status)
	}
}

func TestPortal_NameAndLifetimeRules(t *testing.T) {
	env := startPortal(t)
	b := env.browser(t)
	env.signIn(t, b, companyClaims("frank@momentouspay.com"))
	_, csrf := env.dashboard(t, b)

	for _, tc := range []struct {
		name, ttl string
		want      int
	}{
		{"ops", "30d", http.StatusForbidden},  // operator-reserved
		{"www", "30d", http.StatusBadRequest}, // the landing page
		{"bad_name", "30d", http.StatusBadRequest},
		{"-lead", "30d", http.StatusBadRequest},
		{"frank", "3650d", http.StatusBadRequest}, // not an offered lifetime
		{"frank", "", http.StatusBadRequest},
	} {
		status, tok := env.mint(t, b, env.base, url.Values{"csrf": {csrf}, "name": {tc.name}, "ttl": {tc.ttl}})
		if status != tc.want || tok != "" {
			t.Fatalf("name %q ttl %q: status %d token %q, want %d and no token", tc.name, tc.ttl, status, tok, tc.want)
		}
	}

	status, tok := env.mint(t, b, env.base, url.Values{"csrf": {csrf}, "name": {"frank"}, "ttl": {"90d"}})
	if status != http.StatusOK {
		t.Fatalf("90d: status %d", status)
	}
	c, err := token.Parse(portalSigningKey, tok)
	if err != nil {
		t.Fatal(err)
	}
	if life := time.Until(time.Unix(c.Exp, 0)); life > 90*24*time.Hour+time.Minute {
		t.Fatalf("lifetime %s exceeds the 90-day cap", life)
	}
}

func TestPortal_ApexOnly(t *testing.T) {
	env := startPortal(t)
	b := env.browser(t)
	_, port, _ := net.SplitHostPort(env.proxyAddr)

	// On a tunnel subdomain /app belongs to the tunnel, not the portal.
	resp, body := get(t, b, "http://alice.localhost:"+port+"/app")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "tunnel offline") {
		t.Fatalf("/app on a tunnel subdomain: status %d, want the tunnel's 502", resp.StatusCode)
	}
	// www. sends portal paths to the apex.
	resp, _ = get(t, b, "http://www.localhost:"+port+"/app")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != env.base+"/app" {
		t.Fatalf("www /app: status %d → %q, want 302 → %s/app", resp.StatusCode, resp.Header.Get("Location"), env.base)
	}
	// The landing page links to the portal.
	if _, body := get(t, b, env.base+"/"); !strings.Contains(body, `href="/app"`) {
		t.Fatal("landing page has no sign-in link")
	}
}
