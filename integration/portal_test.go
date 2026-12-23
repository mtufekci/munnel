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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
	downloads string // the portal's downloads dir (fake clients)
}

// sharedToken is a static token, like the team's shared dev token.
const sharedToken = "shared-test-token"

// fakeClient is what the fake downloads dir holds for a client file: a
// script, so an installed copy can be told apart and run.
func fakeClient(name string) string { return "#!/bin/sh\necho fake " + name + "\n" }

// startPortal runs a server with the portal on, for momentouspay.com
// accounts, with "ops" reserved by the operator, a shared static token, and
// fake clients (plus a stray file the portal must never serve) to download.
func startPortal(t *testing.T) *portalEnv {
	t.Helper()
	downloads := t.TempDir()
	for _, name := range []string{"munnel-darwin-arm64", "munnel-darwin-amd64", "munnel-linux-amd64", "munnel-linux-arm64", "munnel-windows-amd64.exe"} {
		if err := os.WriteFile(filepath.Join(downloads, name), []byte(fakeClient(name)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(downloads, "notes.txt"), []byte("not for download"), 0o644); err != nil {
		t.Fatal(err)
	}
	auth, err := server.NewAuthenticatorWith(server.AuthOptions{
		Tokens:     sharedToken,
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
		Tunnels:        srv.Tunnels,
		ConnectAddr:    srv.ControlListener().Addr().String(),
		DownloadsDir:   downloads,
		AuthURL:        g.srv.URL + "/auth",
		TokenURL:       g.srv.URL + "/token",
		Logger:         quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	slot.p = p
	ctx, cancel := context.WithCancel(context.Background())
	go srv.ListenAndServe(ctx)
	t.Cleanup(cancel)
	return &portalEnv{srv: srv, base: base, proxyAddr: proxyAddr, google: g, downloads: downloads}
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

// sections splits a dashboard into its "Your live tunnels" and "All live
// tunnels" parts.
func sections(t *testing.T, body string) (mine, all string) {
	t.Helper()
	i := strings.Index(body, "<h2>Your live tunnels</h2>")
	j := strings.Index(body, "<h2>All live tunnels")
	k := strings.Index(body, "<h2>Install the client</h2>")
	if i < 0 || j < i || k < j {
		t.Fatal("dashboard is missing its tunnel sections")
	}
	return body[i:j], body[j:k]
}

// tunnelFrom is the client address the server recorded for tunnel name.
func (e *portalEnv) tunnelFrom(t *testing.T, name string) string {
	t.Helper()
	for _, tu := range e.srv.Tunnels() {
		if tu.Name == name {
			return tu.From
		}
	}
	t.Fatalf("no live tunnel %q", name)
	return ""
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
	aliceFrom := env.tunnelFrom(t, "alice-api")
	body, _ = env.dashboard(t, b)
	if mine, _ := sections(t, body); !strings.Contains(mine, ">alice-api</a>") || !strings.Contains(mine, aliceFrom) {
		t.Fatal("alice's dashboard does not list her tunnel, with its address, under her tunnels")
	}

	// A tunnel on the shared static token has no account behind it.
	if ok, _, msg := tryConnect(t, client.Config{
		LocalPort: serverPort(t, local.URL), ServerAddr: env.srv.ControlListener().Addr().String(),
		Subdomain: "team-demo", Token: sharedToken,
	}); !ok {
		t.Fatalf("shared-token tunnel refused: %s", msg)
	}

	// Another account sees every live tunnel and who opened it, but only its
	// own under its tunnels, and nobody else's client address.
	bob := env.browser(t)
	if resp, _ := env.signIn(t, bob, companyClaims("bob@momentouspay.com")); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob's sign-in: status %d", resp.StatusCode)
	}
	body, _ = env.dashboard(t, bob)
	mine, all := sections(t, body)
	if strings.Contains(mine, "alice-api") {
		t.Fatal("bob's own tunnels list alice's tunnel")
	}
	if !strings.Contains(all, ">alice-api</a>") || !strings.Contains(all, "alice@momentouspay.com") {
		t.Fatal("bob's dashboard does not show alice's tunnel and owner under all tunnels")
	}
	if !strings.Contains(all, ">team-demo</a>") || !strings.Contains(all, "shared token") {
		t.Fatal("bob's dashboard does not show the shared-token tunnel as such")
	}
	if strings.Contains(body, aliceFrom) || strings.Contains(body, env.tunnelFrom(t, "team-demo")) {
		t.Fatal("bob's dashboard shows another client's address")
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

	// The mint helper sets Origin by hand, but a browser derives it from the
	// page's Referrer-Policy: under no-referrer it sends "Origin: null" even
	// same-origin, and the guard below would refuse every real user.
	page, _ := get(t, b, env.base+"/app")
	if got := page.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("/app Referrer-Policy = %q, want same-origin (browsers must send a real Origin)", got)
	}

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

func TestPortal_Downloads(t *testing.T) {
	env := startPortal(t)
	anon := env.browser(t) // no session: a terminal running the installer has none

	resp, body := get(t, anon, env.base+"/download/munnel-linux-amd64")
	if resp.StatusCode != http.StatusOK || body != fakeClient("munnel-linux-amd64") {
		t.Fatalf("client download: status %d, body %q", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `attachment; filename="munnel-linux-amd64"`) {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	// Only the known client names are served, whatever else the folder holds.
	for _, path := range []string{"/download/notes.txt", "/download/", "/download/..%2fnotes.txt", "/download/munnel-plan9-amd64"} {
		if resp, _ := get(t, anon, env.base+path); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status %d, want 404", path, resp.StatusCode)
		}
	}

	resp, script := get(t, anon, env.base+"/install.sh")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(script, "#!/bin/sh") ||
		!strings.Contains(script, "BASE='"+env.base+"'") ||
		!strings.Contains(script, "SERVER='"+env.srv.ControlListener().Addr().String()+"'") {
		t.Fatalf("install.sh: status %d, script:\n%s", resp.StatusCode, script)
	}

	// The signed-in pages point at both.
	b := env.browser(t)
	env.signIn(t, b, companyClaims("gina@momentouspay.com"))
	body, csrf := env.dashboard(t, b)
	if !strings.Contains(body, "curl -fsSL "+env.base+"/install.sh | sh") || !strings.Contains(body, `href="/download/munnel-darwin-arm64"`) {
		t.Fatal("dashboard has no installer line or download links")
	}
	req, _ := http.NewRequest(http.MethodPost, env.base+"/app/token", strings.NewReader(url.Values{"csrf": {csrf}, "ttl": {"7d"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", env.base)
	resp, err := b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	tok := tokenRE.FindStringSubmatch(string(page))
	if tok == nil || !strings.Contains(string(page), "install.sh | sh -s -- --token '"+tok[1]+"'") {
		t.Fatal("token page has no one-line install with the token")
	}
}

// TestPortal_InstallScript runs the served installer the way the pages say:
// curl … | sh -s -- --token, into a scratch HOME.
func TestPortal_InstallScript(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("the installer is for macOS and Linux")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not found")
	}
	env := startPortal(t)
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	install := func(args string) (string, error) {
		cmd := exec.Command("sh", "-c", "curl -fsSL '"+env.base+"/install.sh' | sh -s -- "+args)
		cmd.Env = append(os.Environ(), "HOME="+home, "MUNNEL_INSTALL_DIR="+bin)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	conf := filepath.Join(home, ".munnel", "config")
	tok := "m1.eyJpZCI6InRva18wMTIzIn0.c2ln"

	out, err := install("--token '" + tok + "'")
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	want := fakeClient("munnel-" + runtime.GOOS + "-" + runtime.GOARCH)
	if got, err := os.ReadFile(filepath.Join(bin, "munnel")); err != nil || string(got) != want {
		t.Fatalf("installed client = %q (%v), want the %s/%s build", got, err, runtime.GOOS, runtime.GOARCH)
	}
	if fi, _ := os.Stat(filepath.Join(bin, "munnel")); fi == nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatal("installed client is not executable")
	}
	b, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"server=" + env.srv.ControlListener().Addr().String(), "tls=false", "token=" + tok} {
		if !strings.Contains(string(b), line+"\n") {
			t.Fatalf("config lacks %q:\n%s", line, b)
		}
	}
	if fi, _ := os.Stat(conf); fi.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v, want 0600", fi.Mode().Perm())
	}

	// Without --token an existing config (and its token) is kept.
	if out, err := install(""); err != nil || !strings.Contains(out, "kept") {
		t.Fatalf("re-install without a token: %v\n%s", err, out)
	}
	if after, _ := os.ReadFile(conf); string(after) != string(b) {
		t.Fatal("re-install without a token changed the config")
	}
	// Anything that is not token-shaped never reaches the config.
	if out, err := install(`--token 'x
server=evil.example:7002'`); err == nil {
		t.Fatalf("a multi-line token was accepted:\n%s", out)
	}
	if after, _ := os.ReadFile(conf); string(after) != string(b) {
		t.Fatal("a refused token changed the config")
	}
}
