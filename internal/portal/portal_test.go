package portal

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mtufekci/munnel/internal/token"
)

func testPortal(t *testing.T, base string) *Portal {
	t.Helper()
	p, err := New(Config{
		BaseURL:        base,
		ClientID:       "cid",
		ClientSecret:   "secret",
		AllowedDomains: []string{"Example.com", "example.com"},
		Key:            []byte("k"),
		Mint:           func(token.MintOpts) (string, error) { return "", nil },
		IsReserved:     func(string) bool { return false },
		Tunnels:        func() []Tunnel { return nil },
		TunnelURL:      func(n string) string { return "https://" + n + ".t.example" },
		ConnectAddr:    "t.example:7002",
		Logger:         log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Over https the cookies are __Host- prefixed and Secure, so a tunnel
// subdomain can neither read nor plant them.
func TestCookies_HostPrefixOverHTTPS(t *testing.T) {
	p := testPortal(t, "https://t.example/")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://t.example/login", nil))
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("cookies = %v", cs)
	}
	c := cs[0]
	if c.Name != "__Host-munnel_oauth" || !c.Secure || c.Path != "/" || c.Domain != "" || !c.HttpOnly {
		t.Fatalf("oauth cookie %+v: want __Host-, Secure, Path=/, no Domain, HttpOnly", c)
	}
	if p.RedirectURI() != "https://t.example/auth/callback" {
		t.Fatalf("redirect URI %q", p.RedirectURI())
	}

	plain := testPortal(t, "http://localhost:8080")
	if plain.sessionCookie() != "munnel_portal" || plain.secure {
		t.Fatal("over http the cookies must be plain (browsers refuse __Host- without Secure)")
	}
}

// A value sealed for one purpose never opens as another, and any change to
// a sealed value is refused.
func TestCookies_PurposeAndTamper(t *testing.T) {
	p := testPortal(t, "https://t.example")
	st := p.seal(purposeOAuth, oauthState{State: "s", Nonce: "n", Verifier: "v", Exp: time.Now().Add(time.Hour).Unix()})
	var s session
	if p.open(purposeSession, st, &s) == nil {
		t.Fatal("an OAuth-state value opened as a session")
	}
	good := p.seal(purposeSession, session{Email: "a@example.com", CSRF: "c", Exp: time.Now().Add(time.Hour).Unix()})
	if err := p.open(purposeSession, good, &s); err != nil || s.Email != "a@example.com" {
		t.Fatalf("own session does not open: %v", err)
	}
	enc, sig, _ := strings.Cut(strings.TrimPrefix(good, sealPrefix), ".")
	payload, _ := base64.RawURLEncoding.DecodeString(enc)
	forged := strings.Replace(string(payload), "a@example.com", "b@example.com", 1)
	if p.open(purposeSession, sealPrefix+b64([]byte(forged))+"."+sig, &s) == nil {
		t.Fatal("an edited session opened")
	}
	other := testPortal(t, "https://t.example")
	other.cfg.Key = []byte("another key")
	if other.open(purposeSession, good, &s) == nil {
		t.Fatal("a session opened under another key")
	}
}

func TestIDToken_ClaimShapes(t *testing.T) {
	p := testPortal(t, "https://t.example")
	jwt := func(c map[string]any) string {
		b, _ := json.Marshal(c)
		return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".c2ln"
	}
	base := func() map[string]any {
		return map[string]any{"iss": "accounts.google.com", "aud": "cid", "exp": time.Now().Add(time.Minute).Unix(),
			"nonce": "n", "email": "Ada@EXAMPLE.com", "email_verified": "true", "hd": "example.com"}
	}
	id, err := p.verifyIDToken(jwt(base()), "n", time.Now())
	if err != nil || id.Email != "ada@example.com" {
		t.Fatalf("string email_verified, mixed-case email: %+v %v", id, err)
	}
	c := base()
	c["aud"] = []string{"cid"}
	if _, err := p.verifyIDToken(jwt(c), "n", time.Now()); err != nil {
		t.Fatalf("aud as a one-element array: %v", err)
	}
	c["aud"] = []string{"cid", "someone-else"}
	if _, err := p.verifyIDToken(jwt(c), "n", time.Now()); err == nil {
		t.Fatal("a token for several audiences was accepted")
	}
	if _, err := p.verifyIDToken(jwt(base()), "", time.Now()); err == nil {
		t.Fatal("an empty expected nonce was accepted")
	}
	if _, err := p.verifyIDToken("not-a-jwt", "n", time.Now()); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestExampleName(t *testing.T) {
	for in, want := range map[string]string{
		"ada.lovelace@x.com": "ada-lovelace",
		"Bob_Smith+tag@x":    "bob-smith-tag",
		"www@x":              "myapp",
		"...@x":              "myapp",
	} {
		if got := exampleName(in); got != want {
			t.Errorf("exampleName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNew_RefusesBadConfig(t *testing.T) {
	ok := Config{BaseURL: "https://t.example", ClientID: "c", ClientSecret: "s", AllowedDomains: []string{"example.com"},
		Mint: func(token.MintOpts) (string, error) { return "", nil }, IsReserved: func(string) bool { return false },
		Tunnels: func() []Tunnel { return nil }, TunnelURL: func(string) string { return "" }, ConnectAddr: "t:7002"}
	for name, edit := range map[string]func(*Config){
		"path in base URL":         func(c *Config) { c.BaseURL = "https://t.example/portal" },
		"no scheme":                func(c *Config) { c.BaseURL = "t.example" },
		"no secret":                func(c *Config) { c.ClientSecret = "" },
		"no domains":               func(c *Config) { c.AllowedDomains = []string{" "} },
		"email as domain":          func(c *Config) { c.AllowedDomains = []string{"me@example.com"} },
		"no connect address":       func(c *Config) { c.ConnectAddr = "" },
		"no mint function":         func(c *Config) { c.Mint = nil },
		"quote in connect address": func(c *Config) { c.ConnectAddr = "t'; rm -rf ~; ':7002" },
		"quote in base URL":        func(c *Config) { c.BaseURL = "https://t'.example" },
	} {
		c := ok
		edit(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(ok); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
}
