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
			"installCommand":        fmt.Sprintf("curl -fsSL %s/downloads/install.sh | sh", s.cfg.PublicURL),
			"installCommandWindows": fmt.Sprintf("irm %s/downloads/install.ps1 | iex", s.cfg.PublicURL),
			"checksumsUrl":          fmt.Sprintf("%s/downloads/SHA256SUMS", s.cfg.PublicURL),
			"binaries":              artifacts,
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

	case "install.ps1":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, renderPowerShellInstallScript(s.cfg.PublicURL))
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

func renderPowerShellInstallScript(publicURL string) string {
	return fmt.Sprintf(`$ErrorActionPreference = "Stop"

$BaseUrl = if ($env:LOCKBOX_URL) { $env:LOCKBOX_URL.TrimEnd("/") } else { "%s" }
$Bin = "lockbox-windows-amd64.exe"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lockbox-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $BinPath = Join-Path $TmpDir "lockbox.exe"
    $SumsPath = Join-Path $TmpDir "SHA256SUMS"

    Write-Host "Downloading $Bin from $BaseUrl/downloads/$Bin..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/downloads/$Bin" -OutFile $BinPath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/downloads/SHA256SUMS" -OutFile $SumsPath

    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match ("\s+" + [regex]::Escape($Bin) + "$") } | Select-Object -First 1
    if ($ExpectedLine) {
        $Expected = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
        $Actual = (Get-FileHash -Algorithm SHA256 -Path $BinPath).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "Checksum mismatch! Expected $Expected, got $Actual"
        }
        Write-Host "Checksum verified ($Actual)."
    }

    $InstallDir = if ($env:LOCKBOX_INSTALL_DIR) { $env:LOCKBOX_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\lockbox" }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $DestPath = Join-Path $InstallDir "lockbox.exe"
    Move-Item -Force -Path $BinPath -Destination $DestPath

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathEntries = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($PathEntries -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH."
    }

    Write-Host "Installed lockbox CLI to $DestPath"
    Write-Host "Run: lockbox config set --url $BaseUrl"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
`, publicURL)
}
