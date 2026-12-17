package portal

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

// clientTargets are the prebuilt clients the portal offers, by file name.
// Only these names are ever served from DownloadsDir.
var clientTargets = []struct {
	File  string
	Label string
}{
	{"munnel-darwin-arm64", "macOS, Apple silicon"},
	{"munnel-darwin-amd64", "macOS, Intel"},
	{"munnel-linux-amd64", "Linux, x86-64"},
	{"munnel-linux-arm64", "Linux, arm64"},
	{"munnel-windows-amd64.exe", "Windows, x86-64"},
}

// download is one offered client, for the pages.
type download struct {
	URL   string
	Label string
}

// downloads lists the clients present in DownloadsDir.
func (p *Portal) downloads() []download {
	if p.cfg.DownloadsDir == "" {
		return nil
	}
	var out []download
	for _, t := range clientTargets {
		if fi, err := os.Stat(filepath.Join(p.cfg.DownloadsDir, t.File)); err == nil && fi.Mode().IsRegular() {
			out = append(out, download{URL: pathDownload + t.File, Label: t.Label})
		}
	}
	return out
}

// handleDownload serves one prebuilt client. Public, like the installer
// that fetches it.
func (p *Portal) handleDownload(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, pathDownload)
	known := false
	for _, t := range clientTargets {
		known = known || t.File == name
	}
	if !known || p.cfg.DownloadsDir == "" {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filepath.Join(p.cfg.DownloadsDir, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// handleInstallScript serves the installer for macOS and Linux:
//
//	curl -fsSL https://<domain>/install.sh | sh -s -- --token '<token>'
//
// It is plain text, so a browser shows it for reading first.
func (p *Portal) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	if len(p.downloads()) == 0 {
		http.NotFound(w, r)
		return
	}
	tls := "false"
	if p.cfg.ConnectTLS {
		tls = "true"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := installTpl.Execute(w, struct{ BaseURL, ConnectAddr, TLS string }{p.cfg.BaseURL, p.cfg.ConnectAddr, tls}); err != nil {
		p.cfg.Logger.Printf("portal: install.sh: %v", err)
	}
}

// installTpl is POSIX sh. Its values are the portal's own config (an origin
// and a host:port, both checked in New), single-quoted. The token comes from
// the command line and must look like a token before it reaches the config.
var installTpl = template.Must(template.New("install.sh").Parse(`#!/bin/sh
# munnel client installer for {{.BaseURL}} (macOS and Linux).
#
#   curl -fsSL {{.BaseURL}}/install.sh | sh -s -- --token '<token>'
#
# Installs the client to /usr/local/bin when writable, else ~/.local/bin
# (MUNNEL_INSTALL_DIR overrides), and writes ~/.munnel/config for this server.
# Get a token at {{.BaseURL}}/app. Without --token an existing config is kept.
set -eu

BASE='{{.BaseURL}}'
SERVER='{{.ConnectAddr}}'
TLS='{{.TLS}}'
TOKEN=''

fail() { echo "munnel install: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --token) [ $# -ge 2 ] || fail "--token needs a value"; TOKEN=$2; shift 2 ;;
    --token=*) TOKEN=${1#--token=}; shift ;;
    *) fail "unknown argument: $1" ;;
  esac
done
case "$TOKEN" in
  *[!A-Za-z0-9._-]*) fail "that is not a munnel token (copy it from $BASE/app)" ;;
esac

case "$(uname -s)" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  *) fail "unsupported system $(uname -s); download the client from $BASE/app" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail "unsupported CPU $(uname -m); download the client from $BASE/app" ;;
esac

dest=${MUNNEL_INSTALL_DIR:-}
if [ -z "$dest" ]; then
  if [ -w /usr/local/bin ]; then dest=/usr/local/bin; else dest=$HOME/.local/bin; fi
fi
mkdir -p "$dest"

tmp=$(mktemp "${TMPDIR:-/tmp}/munnel.XXXXXX")
trap 'rm -f "$tmp"' EXIT
url="$BASE/download/munnel-$os-$arch"
echo "→ downloading $url"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$url" -o "$tmp" || fail "download failed"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$tmp" "$url" || fail "download failed"
else
  fail "curl or wget is needed"
fi
[ -s "$tmp" ] || fail "the download is empty"
chmod 755 "$tmp"
mv -f "$tmp" "$dest/munnel"
echo "✓ installed $dest/munnel"

conf=$HOME/.munnel/config
if [ -n "$TOKEN" ] || [ ! -f "$conf" ]; then
  mkdir -p "$HOME/.munnel"
  (
    umask 077
    {
      echo "# munnel client defaults, written by $BASE/install.sh"
      echo "# precedence: flag > env > this file"
      echo "server=$SERVER"
      echo "tls=$TLS"
      if [ -n "$TOKEN" ]; then
        echo "token=$TOKEN"
      else
        echo "# no token yet: create one at $BASE/app and re-run with --token"
      fi
    } > "$conf"
  )
  chmod 600 "$conf"
  echo "✓ wrote $conf"
else
  echo "• kept $conf (re-run with --token to replace it)"
fi

case ":$PATH:" in
  *":$dest:"*) ;;
  *) echo "note: $dest is not on your PATH; add it, e.g. export PATH=\"$dest:\$PATH\"" ;;
esac
echo "next: munnel 3000 -s <name>"
`))
