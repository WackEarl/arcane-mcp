package app

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	canaryKey        = "canary-key-0123456789"
	canaryToken      = "canary-token-0123456789abcdefghijklmnop"
	canaryShortToken = "canary-short-token"
)

type canaryTransport struct{}

func (canaryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+canaryToken)
	return http.DefaultTransport.RoundTrip(r)
}

func secretFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestServeNoSecretsOnStderr runs Serve with the debug log level through the
// fetch path, the file path and the error paths. Neither stderr nor a tool
// answer may ever carry the API key or a Bearer token.
func TestServeNoSecretsOnStderr(t *testing.T) {
	t.Parallel()

	// arcane answers the spec only with the key and lets every tool call fail
	// with an error that echoes the secrets.
	arcane := func(t *testing.T) string {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/openapi.json" {
				if r.Header.Get("X-API-Key") != canaryKey {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				fmt.Fprint(w, serveSpec)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"rejected %s and %s"}`, r.Header.Get("X-API-Key"), canaryToken)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}

	secretFree := func(t *testing.T, what, text string) {
		t.Helper()
		for _, secret := range []string{canaryKey, canaryToken, canaryShortToken} {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains %q:\n%s", what, secret, text)
			}
		}
	}
	vars := func(t *testing.T, extra map[string]string) map[string]string {
		t.Helper()
		v := map[string]string{
			"ARCANE_API_KEY_FILE":   secretFile(t, canaryKey),
			"ARCANE_MCP_TOKEN_FILE": secretFile(t, canaryToken),
			"ARCANE_MCP_LOG_LEVEL":  "debug",
		}
		maps.Copy(v, extra)
		return v
	}

	// serve starts the service, optionally calls the one tool, stops it and
	// checks everything it wrote.
	serve := func(t *testing.T, extra map[string]string, callTool bool, want ...string) {
		t.Helper()
		addr, errOut, stop := startServe(t, serveEnv(t, vars(t, extra)))
		if callTool {
			c := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil)
			session, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{
				Endpoint: "http://" + addr + "/mcp", HTTPClient: &http.Client{Transport: canaryTransport{}},
				MaxRetries: -1, DisableStandaloneSSE: true,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_environments"})
			if err != nil || !res.IsError {
				t.Fatalf("call: %v, %+v, want a tool error", err, res)
			}
			text := res.Content[0].(*mcp.TextContent).Text
			if !strings.HasPrefix(text, "Arcane HTTP 500: rejected") {
				t.Errorf("answer = %q", text)
			}
			secretFree(t, "the tool answer", text)
			_ = session.Close()
		}
		if code := stop(); code != ExitOK {
			t.Errorf("exit = %d, want 0", code)
		}
		logs := errOut.String()
		for _, w := range append([]string{"spec loaded"}, want...) {
			if !strings.Contains(logs, w) {
				t.Errorf("stderr lacks %q:\n%s", w, logs)
			}
		}
		secretFree(t, "stderr", logs)
	}

	refused := func(t *testing.T, extra map[string]string, want string) {
		t.Helper()
		var errOut bytes.Buffer
		if code := Serve(t.Context(), serveEnv(t, vars(t, extra)), "test", &errOut, nil); code != ExitUsage {
			t.Errorf("exit = %d, want %d", code, ExitUsage)
		}
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr = %q, want %q", errOut.String(), want)
		}
		secretFree(t, "stderr", errOut.String())
	}

	t.Run("spec-fetched-with-key", func(t *testing.T) {
		t.Parallel()
		serve(t, map[string]string{"ARCANE_URL": arcane(t)}, false,
			"spec fetched from the manager", `"api_key_needed":true`)
	})
	t.Run("spec-file", func(t *testing.T) {
		t.Parallel()
		serve(t, map[string]string{"@spec": serveSpec}, false)
	})
	t.Run("upstream-error-echoes-key", func(t *testing.T) {
		t.Parallel()
		serve(t, map[string]string{"ARCANE_URL": arcane(t)}, true, `"status":"error"`)
	})
	t.Run("plaintext-env-refused", func(t *testing.T) {
		t.Parallel()
		refused(t, map[string]string{"ARCANE_API_KEY": canaryKey, "@spec": serveSpec}, "use ARCANE_API_KEY_FILE")
	})
	t.Run("short-token-file", func(t *testing.T) {
		t.Parallel()
		refused(t, map[string]string{"ARCANE_MCP_TOKEN_FILE": secretFile(t, canaryShortToken), "@spec": serveSpec},
			"token shorter than")
	})
}
