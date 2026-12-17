package portal

import (
	"html/template"
	"net/http"
	"strings"
	"time"
)

var pages = template.Must(template.New("portal").Funcs(template.FuncMap{
	"since": func(t time.Time) string { return time.Since(t).Round(time.Second).String() },
	"date":  func(t time.Time) string { return t.Format("2 Jan 2006 15:04 MST") },
}).Parse(layoutTpl + appTpl + tokenTpl + messageTpl))

// appPage is the dashboard.
type appPage struct {
	Email, Name, CSRF string
	Mine              []Tunnel // opened with this account's tokens, with client address
	All               []Tunnel // every live tunnel; the page leaves out others' addresses
	Downloads         []download
	BaseURL           string
	TTLs              any
	DefaultTTL        string
	FormName          string // refilled after an error
	Error             string
	ConnectAddr       string
	ConnectTLS        bool
	ExampleName       string
	ExampleURL        string
}

// tokenPage shows a freshly minted token, once.
type tokenPage struct {
	Email, CSRF string
	BaseURL     string
	Downloads   []download
	Token, ID   string
	Name        string // "" = any free name
	Expires     time.Time
	RunName     string // name used in the example commands
	URL         string
	ConnectAddr string
	ConnectTLS  bool
}

type messagePage struct {
	Title, Text string
	SignIn      bool
}

func (p *Portal) renderApp(w http.ResponseWriter, status int, s session, formName, errMsg string) {
	all := p.cfg.Tunnels()
	var mine []Tunnel
	for _, t := range all {
		if t.Owner == s.Email {
			mine = append(mine, t)
		}
	}
	p.render(w, status, "app", appPage{
		Email:       s.Email,
		Name:        s.Name,
		CSRF:        s.CSRF,
		Mine:        mine,
		All:         all,
		Downloads:   p.downloads(),
		BaseURL:     p.cfg.BaseURL,
		TTLs:        ttlChoices,
		DefaultTTL:  defaultTTLChoice,
		FormName:    formName,
		Error:       errMsg,
		ConnectAddr: p.cfg.ConnectAddr,
		ConnectTLS:  p.cfg.ConnectTLS,
		ExampleName: exampleName(s.Email),
		ExampleURL:  p.cfg.TunnelURL(exampleName(s.Email)),
	})
}

func (p *Portal) renderToken(w http.ResponseWriter, s session, tp tokenPage) {
	tp.Email, tp.CSRF = s.Email, s.CSRF
	tp.BaseURL, tp.Downloads = p.cfg.BaseURL, p.downloads()
	tp.RunName = tp.Name
	if tp.RunName == "" {
		tp.RunName = exampleName(s.Email)
	}
	tp.URL = p.cfg.TunnelURL(tp.RunName)
	tp.ConnectAddr, tp.ConnectTLS = p.cfg.ConnectAddr, p.cfg.ConnectTLS
	p.render(w, http.StatusOK, "token", tp)
}

func (p *Portal) renderMessage(w http.ResponseWriter, status int, title, text string, signIn bool) {
	p.render(w, status, "message", messagePage{Title: title, Text: text, SignIn: signIn})
}

func (p *Portal) render(w http.ResponseWriter, status int, name string, data any) {
	var b strings.Builder
	if err := pages.ExecuteTemplate(&b, name, data); err != nil {
		p.cfg.Logger.Printf("portal: render %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(b.String()))
}

// exampleName turns an email into a plausible tunnel name for the example
// commands: "ada.lovelace@x" → "ada-lovelace".
func exampleName(email string) string {
	local, _, _ := strings.Cut(email, "@")
	var b strings.Builder
	for _, r := range strings.ToLower(local) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if len(name) > 40 {
		name = strings.Trim(name[:40], "-")
	}
	if name == "" || name == "www" {
		return "myapp"
	}
	return name
}

const layoutTpl = `
{{define "head"}}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>munnel — {{.}}</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0e0c0d;color:#e8e6e3;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;-webkit-font-smoothing:antialiased;line-height:1.6}
a{color:#c8b6ff}
.wrap{max-width:46rem;margin:0 auto;padding:3rem 1.5rem 4rem}
header{display:flex;align-items:baseline;justify-content:space-between;gap:1rem;flex-wrap:wrap;margin-bottom:2rem}
header h1{font-size:1.6rem;margin:0;letter-spacing:-.02em}
header h1 a{color:#e8e6e3;text-decoration:none}
.who{color:#a09a92;font-size:.82rem;display:flex;gap:.75rem;align-items:center}
h2{font-size:1rem;margin:2.25rem 0 .75rem;color:#f3ede6}
p,li{color:#a09a92;font-size:.88rem}
.card{border:1px solid #2a2320;border-radius:.75rem;padding:1.25rem;background:#121010}
label{display:block;font-size:.82rem;color:#c9c2ba;margin:.9rem 0 .3rem}
input[type=text],select,textarea{font:inherit;font-size:.88rem;width:100%;padding:.5rem .6rem;background:#1c1917;color:#e8e6e3;border:1px solid #3a3531;border-radius:.4rem}
textarea{resize:none;word-break:break-all}
.hint{font-size:.78rem;color:#7d766f;margin:.3rem 0 0}
button,.btn{font:inherit;font-size:.88rem;display:inline-block;padding:.55rem 1.1rem;background:#c8b6ff;color:#0e0c0d;border:0;border-radius:.45rem;cursor:pointer;font-weight:600;text-decoration:none;margin-top:1.1rem}
button.link{background:none;color:#a09a92;padding:0;margin:0;font-weight:400;text-decoration:underline}
.err{border:1px solid #6b2b2b;background:#2a1414;color:#f3c4c4;border-radius:.5rem;padding:.6rem .8rem;font-size:.85rem}
.warn{border:1px solid #6b5a2b;background:#2a2414;color:#f3e2c4;border-radius:.5rem;padding:.6rem .8rem;font-size:.85rem}
pre{background:#161213;border:1px solid #2a2320;border-radius:.5rem;padding:.8rem 1rem;font-size:.8rem;overflow-x:auto;color:#e8e6e3;white-space:pre-wrap;word-break:break-all}
table{width:100%;border-collapse:collapse;font-size:.85rem}
td,th{text-align:left;padding:.45rem .3rem;border-bottom:1px solid #2a2320}
th{color:#7d766f;font-weight:400}
.dot{display:inline-block;width:.5rem;height:.5rem;border-radius:50%;background:#5eead4;margin-right:.4rem}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem;font-size:.85rem;margin:1rem 0 0}
.muted{color:#7d766f}
ul.dl{padding-left:1.1rem;margin:.3rem 0 1rem}
dt{color:#7d766f}dd{margin:0}
</style>
</head>
<body><div class="wrap">{{end}}

{{define "top"}}<header><h1><a href="/app">munnel</a></h1>
<div class="who"><span>{{.Email}}</span>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="link" type="submit">sign out</button></form></div>
</header>{{end}}

{{define "foot"}}</div></body></html>{{end}}
`

const appTpl = `
{{define "app"}}{{template "head" "your tunnels"}}{{template "top" .}}
<h2>Get a tunnel token</h2>
<form class="card" method="post" action="/app/token">
{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="name">Tunnel name (optional)</label>
<input type="text" id="name" name="name" value="{{.FormName}}" placeholder="any free name" maxlength="63" autocomplete="off" spellcheck="false">
<p class="hint">Leave empty for a token that opens any free name (pick it with <code>-s</code>). A name binds the token to that one name. Names are first come, first served: nobody owns one, and only one tunnel holds it at a time.</p>
<label for="ttl">Valid for</label>
<select id="ttl" name="ttl">{{range .TTLs}}<option value="{{.Value}}"{{if eq .Value $.DefaultTTL}} selected{{end}}>{{.Label}}</option>{{end}}</select>
<button type="submit">Create token</button>
</form>

<h2>Your live tunnels</h2>
{{if .Mine}}<table><tr><th>name</th><th>up for</th><th>from</th></tr>
{{range .Mine}}<tr><td><span class="dot"></span><a href="{{.URL}}" rel="noopener">{{.Name}}</a></td><td>{{since .Since}}</td><td>{{.From}}</td></tr>{{end}}
</table>{{else}}<p>None right now. Tunnels opened with tokens from this page show up here.</p>{{end}}

<h2>All live tunnels{{if .All}} ({{len .All}}){{end}}</h2>
{{if .All}}<table><tr><th>name</th><th>opened by</th><th>up for</th></tr>
{{range .All}}<tr><td><span class="dot"></span><a href="{{.URL}}" rel="noopener">{{.Name}}</a></td><td>{{if .Owner}}{{.Owner}}{{else if .Signed}}<span class="muted">signed token, no account</span>{{else}}<span class="muted">shared token</span>{{end}}</td><td>{{since .Since}}</td></tr>{{end}}
</table>
<p class="hint">Every signed-in teammate sees this list. "Shared token" and "signed token, no account" tunnels were opened without a portal token, so the server cannot say whose they are.</p>
{{else}}<p>No tunnel is up on this server right now.</p>{{end}}

<h2>Install the client</h2>
{{if .Downloads}}<p>macOS or Linux, in a terminal:</p>
<pre>curl -fsSL {{.BaseURL}}/install.sh | sh</pre>
<p class="hint">It puts <code>munnel</code> on your PATH and points it at this server. Create a token above and the next page gives you the same line with <code>--token</code>, which saves it too.</p>
<p>Or download it:</p>
<ul class="dl">{{range .Downloads}}<li><a href="{{.URL}}">{{.Label}}</a></li>{{end}}</ul>
<p class="hint">A file saved by the browser will not run as it is. On macOS make it runnable and clear the download quarantine: <code>chmod +x munnel-darwin-arm64 &amp;&amp; xattr -d com.apple.quarantine munnel-darwin-arm64</code> (use the file you downloaded), then move it onto your PATH as <code>munnel</code>. On Linux <code>chmod +x</code> is enough. On Windows, if SmartScreen warns, choose More info, then Run anyway. The curl line above does all of this for you.</p>
{{else}}<p>Install the client from a munnel checkout with <code>./install-dev.sh</code>.</p>{{end}}
<p>Then run your app's port, e.g.</p>
<pre>munnel 3000 -s {{.ExampleName}}</pre>
<p class="hint">and it shows up at {{.ExampleURL}}. The client talks to <code>{{.ConnectAddr}}</code>{{if .ConnectTLS}} over TLS{{end}}.</p>
{{template "foot"}}{{end}}
`

const tokenTpl = `
{{define "token"}}{{template "head" "your token"}}{{template "top" .}}
<h2>Your token</h2>
<div class="warn">Shown once. Copy it now: the server keeps no copy. Anyone holding it can open tunnels as you until it expires.</div>
<label for="tok">Token</label>
<textarea id="tok" rows="4" readonly>{{.Token}}</textarea>
<dl>
<dt>id</dt><dd>{{.ID}}</dd>
<dt>name</dt><dd>{{if .Name}}{{.Name}} only{{else}}any free name{{end}}</dd>
<dt>expires</dt><dd>{{date .Expires}}</dd>
</dl>

<h2>Set up this machine</h2>
{{if .Downloads}}<p>macOS or Linux: install the client and save this token in one go.</p>
<pre>curl -fsSL {{.BaseURL}}/install.sh | sh -s -- --token '{{.Token}}'</pre>
<p class="hint">This replaces <code>~/.munnel/config</code>. Windows: <a href="/download/munnel-windows-amd64.exe">download munnel.exe</a> and put the lines below in <code>%USERPROFILE%\.munnel\config</code>.</p>
<p>Client already installed? Set it in <code>~/.munnel/config</code>, replacing any <code>token=</code> line:</p>
{{else}}<p>Set it in <code>~/.munnel/config</code> (the file <code>install-dev.sh</code> writes), replacing any <code>token=</code> line:</p>{{end}}
<pre>server={{.ConnectAddr}}
{{if .ConnectTLS}}tls=true
{{end}}token={{.Token}}</pre>

<h2>Run it</h2>
<pre>munnel 3000 -s {{.RunName}}</pre>
<p>Your app on port 3000 is then at <a href="{{.URL}}" rel="noopener">{{.URL}}</a>.</p>
<p class="hint">Lost it? Create another one. To cut a token off before it expires, ask an operator to revoke id <code>{{.ID}}</code>.</p>
<a class="btn" href="/app">Done</a>
{{template "foot"}}{{end}}
`

const messageTpl = `
{{define "message"}}{{template "head" .Title}}
<header><h1><a href="/">munnel</a></h1></header>
<h2>{{.Title}}</h2>
{{if .Text}}<p>{{.Text}}</p>{{end}}
{{if .SignIn}}<a class="btn" href="/login">Sign in with Google</a>{{end}}
{{template "foot"}}{{end}}
`
