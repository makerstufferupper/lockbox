package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// RunMCPStdio bridges newline-delimited JSON-RPC 2.0 over stdin/stdout directly to
// Lockbox's Streamable HTTP /mcp endpoint using LOCKBOX_TOKEN (replaces Node stdio.js).
func RunMCPStdio(cfg Config, token string) error {
	if strings.TrimSpace(token) == "" {
		token = strings.TrimSpace(os.Getenv("LOCKBOX_TOKEN"))
	}
	if token == "" {
		return errors.New("LOCKBOX_TOKEN environment variable (or --token) is required for mcp-stdio")
	}

	client, err := NewClient(cfg)
	if err != nil {
		return err
	}

	scanner := bufio.NewScanner(os.Stdin)
	// Allow up to 4 MiB JSON-RPC frames
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		req, err := http.NewRequest(http.MethodPost, cfg.URL+"/mcp", bytes.NewBufferString(line))
		if err != nil {
			writeStdioError(line, err.Error())
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token)

		resp, err := client.http.Do(req)
		if err != nil {
			writeStdioError(line, err.Error())
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			writeStdioError(line, readErr.Error())
			continue
		}
		text := strings.TrimSpace(string(body))
		if text == "" {
			continue
		}

		if strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
			for _, chunk := range strings.Split(text, "\n") {
				if strings.HasPrefix(chunk, "data:") {
					if data := strings.TrimSpace(chunk[5:]); data != "" {
						_, _ = fmt.Fprintln(os.Stdout, data)
					}
				}
			}
		} else {
			_, _ = fmt.Fprintln(os.Stdout, text)
		}
	}
	return scanner.Err()
}

func writeStdioError(rawLine, msg string) {
	var parsed struct {
		ID any `json:"id"`
	}
	_ = json.Unmarshal([]byte(rawLine), &parsed)
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      parsed.ID,
		"error": map[string]any{
			"code":    -32603,
			"message": msg,
		},
	})
	_, _ = fmt.Fprintln(os.Stdout, string(out))
}
