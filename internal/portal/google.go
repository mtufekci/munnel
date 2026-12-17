package portal

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Google's OAuth 2.0 / OpenID Connect endpoints. Config.AuthURL and
// Config.TokenURL default to these; tests point them at a fake.
const (
	GoogleAuthURL  = "https://accounts.google.com/o/oauth2/v2/auth"
	GoogleTokenURL = "https://oauth2.googleapis.com/token"
)

// googleIssuers are the iss values Google puts in its ID tokens.
var googleIssuers = map[string]bool{"https://accounts.google.com": true, "accounts.google.com": true}

// clockSkew tolerates a server clock slightly behind Google's.
const clockSkew = time.Minute

// identity is a signed-in account that passed every check.
type identity struct {
	Email string // lower-cased
	Name  string
}

// idClaims are the ID-token claims the portal reads.
type idClaims struct {
	Iss           string   `json:"iss"`
	Aud           audience `json:"aud"`
	Exp           int64    `json:"exp"`
	Nonce         string   `json:"nonce"`
	Email         string   `json:"email"`
	EmailVerified flexBool `json:"email_verified"`
	HD            string   `json:"hd"`
	Name          string   `json:"name"`
}

// audience accepts the aud claim as a string (what Google sends) or as an
// array (what the OIDC spec allows).
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// flexBool accepts true or "true": Google has sent email_verified both ways.
type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	switch strings.Trim(string(b), `"`) {
	case "true":
		*f = true
	case "false", "null":
		*f = false
	default:
		return fmt.Errorf("not a boolean: %s", b)
	}
	return nil
}

// errNotAllowed marks an account that signed in fine at Google but may not
// use the portal (wrong domain, consumer account, unverified email). Its
// message is safe to show the user.
type errNotAllowed struct{ msg string }

func (e errNotAllowed) Error() string { return e.msg }

// authCodeURL is where /login sends the browser: Google's consent page,
// asking only for the account's identity (openid email profile).
func (p *Portal) authCodeURL(state, nonce, verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid email profile"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"prompt":                {"select_account"},
	}
	// hd only preselects the account chooser; verifyIDToken enforces it.
	if len(p.cfg.AllowedDomains) == 1 {
		q.Set("hd", p.cfg.AllowedDomains[0])
	}
	return p.cfg.AuthURL + "?" + q.Encode()
}

// exchange trades an authorization code for Google's ID token, server to
// server, authenticated with the client secret and the PKCE verifier.
func (p *Portal) exchange(ctx context.Context, code, verifier string) (string, error) {
	form := url.Values{
		"code":          {code},
		"client_id":     {p.cfg.ClientID},
		"client_secret": {p.cfg.ClientSecret},
		"redirect_uri":  {p.redirectURI},
		"grant_type":    {"authorization_code"},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("token endpoint: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("token endpoint: %w", err)
	}
	var out struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint: HTTP %d %s %s", resp.StatusCode, out.Error, out.Desc)
	}
	if out.IDToken == "" {
		return "", errors.New("token endpoint: no id_token in the response")
	}
	return out.IDToken, nil
}

// verifyIDToken checks the ID token the code exchange returned and returns
// the account, or an error (errNotAllowed when the account is simply not
// one of ours).
//
// The JWT signature is not checked. The token comes straight from Google's
// token endpoint, over TLS, in reply to a request authenticated with the
// client secret, and Google's OpenID Connect guide says such a token can be
// trusted without validating its signature. Never feed this function a
// token that arrived any other way, such as from the browser.
func (p *Portal) verifyIDToken(raw, nonce string, now time.Time) (identity, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return identity{}, errors.New("id_token: not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return identity{}, errors.New("id_token: bad payload encoding")
	}
	var c idClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return identity{}, fmt.Errorf("id_token: %w", err)
	}
	if !googleIssuers[c.Iss] {
		return identity{}, fmt.Errorf("id_token: issuer %q is not Google", c.Iss)
	}
	if len(c.Aud) != 1 || c.Aud[0] != p.cfg.ClientID {
		return identity{}, errors.New("id_token: issued for another client")
	}
	if c.Exp == 0 || now.After(time.Unix(c.Exp, 0).Add(clockSkew)) {
		return identity{}, errors.New("id_token: expired")
	}
	if nonce == "" || c.Nonce != nonce {
		return identity{}, errors.New("id_token: nonce mismatch")
	}
	return p.allowedAccount(c)
}

// allowedAccount admits only a verified email of an allowed domain on a
// Google Workspace account of an allowed domain. Both checks matter: hd is
// present only on Workspace accounts, and a consumer Google account can be
// registered on any address, a company one included (an ex-employee's, say),
// so the email alone proves nothing.
func (p *Portal) allowedAccount(c idClaims) (identity, error) {
	email := strings.ToLower(strings.TrimSpace(c.Email))
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 {
		return identity{}, errors.New("id_token: no usable email")
	}
	want := strings.Join(p.cfg.AllowedDomains, ", ")
	if !p.domains[email[at+1:]] {
		return identity{}, errNotAllowed{fmt.Sprintf("%s is not an account of %s.", email, want)}
	}
	if !bool(c.EmailVerified) {
		return identity{}, errNotAllowed{fmt.Sprintf("Google has not verified %s.", email)}
	}
	hd := strings.ToLower(strings.TrimSpace(c.HD))
	if hd == "" || !p.domains[hd] {
		return identity{}, errNotAllowed{fmt.Sprintf("%s is not a %s Google Workspace account. Sign in with your work account.", email, want)}
	}
	return identity{Email: email, Name: strings.TrimSpace(c.Name)}, nil
}
