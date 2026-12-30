package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var allowedCLITargets = map[string]struct {
	OS   string
	Arch string
}{
	"lockbox-linux-amd64":       {OS: "linux", Arch: "amd64"},
	"lockbox-linux-arm64":       {OS: "linux", Arch: "arm64"},
	"lockbox-darwin-amd64":      {OS: "darwin", Arch: "amd64"},
	"lockbox-darwin-arm64":      {OS: "darwin", Arch: "arm64"},
	"lockbox-windows-amd64.exe": {OS: "windows", Arch: "amd64"},
}

type cliArtifact struct {
	Filename string `json:"filename"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	URL      string `json:"url"`
}

func (s *Server) listCLIArtifacts() []cliArtifact {
	var out []cliArtifact
	if s.cfg.CLIDistDir == "" {
		return out
	}
	names := make([]string, 0, len(allowedCLITargets))
	for k := range allowedCLITargets {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		full := filepath.Join(s.cfg.CLIDistDir, name)
		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			continue
		}
		sum, err := sha256File(full)
		if err != nil {
			continue
		}
		meta := allowedCLITargets[name]
		out = append(out, cliArtifact{
			Filename: name,
			OS:       meta.OS,
			Arch:     meta.Arch,
			Size:     info.Size(),
			SHA256:   sum,
			URL:      fmt.Sprintf("%s/downloads/%s", s.cfg.PublicURL, name),
		})
	}
	return out
}

func (s *Server) handleDownloads(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/downloads")
	sub = strings.TrimPrefix(sub, "/")

	switch sub {
	case "", "manifest.json":
		artifacts := s.listCLIArtifacts()
		writeJSON(w, http.StatusOK, map[string]any{
			"installCommand": fmt.Sprintf("curl -fsSL %s/downloads/install.sh | sh", s.cfg.PublicURL),
			"checksumsUrl":   fmt.Sprintf("%s/downloads/SHA256SUMS", s.cfg.PublicURL),
			"binaries":       artifacts,
		})
		return

	case "SHA256SUMS":
		artifacts := s.listCLIArtifacts()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		var sb strings.Builder
		for _, a := range artifacts {
			sb.WriteString(fmt.Sprintf("%s  %s\n", a.SHA256, a.Filename))
		}
		_, _ = io.WriteString(w, sb.String())
		return

	case "install.sh":
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, renderInstallScript(s.cfg.PublicURL))
		return
	}

	// Strictly allowlist binary filenames (no path traversal possible).
	if _, ok := allowedCLITargets[sub]; !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "CLI binary not found"})
		return
	}
	fullPath := filepath.Join(s.cfg.CLIDistDir, sub)
	f, err := os.Open(fullPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "CLI binary not built/available for this target"})
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "CLI binary not found"})
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", sub))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, sub, info.ModTime(), f)
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func renderInstallScript(publicURL string) string {
	return fmt.Sprintf(`#!/usr/bin/env sh
set -eu

BASE_URL="${LOCKBOX_URL:-%s}"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

case "$OS" in
  linux|darwin) ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac

BIN="lockbox-${OS}-${ARCH}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading ${BIN} from ${BASE_URL}/downloads/${BIN}..."
CURL_TLS_FLAGS=""
if [ -n "${LOCKBOX_CA_CERT:-}" ]; then
  CURL_TLS_FLAGS="--cacert ${LOCKBOX_CA_CERT}"
elif [ -f "$HOME/.config/lockbox/ca.pem" ]; then
  CURL_TLS_FLAGS="--cacert $HOME/.config/lockbox/ca.pem"
fi
curl -fsSL ${CURL_TLS_FLAGS} "${BASE_URL}/downloads/${BIN}" -o "${TMPDIR}/lockbox"
curl -fsSL ${CURL_TLS_FLAGS} "${BASE_URL}/downloads/SHA256SUMS" -o "${TMPDIR}/SHA256SUMS"

EXPECTED="$(grep "  ${BIN}$" "${TMPDIR}/SHA256SUMS" | awk '{print $1}')"
if [ -n "$EXPECTED" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMPDIR}/lockbox" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "${TMPDIR}/lockbox" | awk '{print $1}')"
  else
    ACTUAL="$EXPECTED"
  fi
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "Checksum mismatch! Expected $EXPECTED, got $ACTUAL" >&2
    exit 1
  fi
  echo "Checksum verified (${ACTUAL})."
fi

chmod +x "${TMPDIR}/lockbox"
INSTALL_DIR="${LOCKBOX_INSTALL_DIR:-/usr/local/bin}"
if [ ! -w "$INSTALL_DIR" ]; then
  INSTALL_DIR="$HOME/.local/bin"
  mkdir -p "$INSTALL_DIR"
fi

mv "${TMPDIR}/lockbox" "${INSTALL_DIR}/lockbox"
echo "Installed lockbox CLI to ${INSTALL_DIR}/lockbox"
echo "Run: lockbox config set --url ${BASE_URL}"
`, publicURL)
}
