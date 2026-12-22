package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/WackEarl/arcane-mcp/internal/config"
)

const (
	serveToken = "serve-token-0123456789abcdefghijklmnop"
	serveKey   = "serve-key-0123456789"
	serveSpec  = `{"openapi":"3.1.0","info":{"version":"3.4.2"},"servers":[{"url":"/api"}],"paths":{
 "/environments":{"get":{"operationId":"ListEnvironments","tags":["Environments"]}}}}`
)

// lockedBuffer is a stderr that the server goroutine writes while the test
// reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// serveEnv returns an Env with the given variables and the secret files in a
// temp directory.
func serveEnv(t *testing.T, vars map[string]string) config.Env {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	all := map[string]string{
		"ARCANE_URL":            "http://127.0.0.1:1",
		"ARCANE_API_KEY_FILE":   write("key", serveKey+"\n"),
		"ARCANE_MCP_TOKEN_FILE": write("token", serveToken+"\n"),
		"ARCANE_MCP_LISTEN":     "127.0.0.1:0",
	}
	for k, v := range vars {
		if v == "-" {
			delete(all, k)
		} else {
			all[k] = v
		}
	}
	if v, ok := all["@spec"]; ok {
		delete(all, "@spec")
		all["ARCANE_MCP_SPEC_FILE"] = write("spec.json", v)
	}
	if v, ok := all["@policy"]; ok {
		delete(all, "@policy")
		all["ARCANE_MCP_POLICY_FILE"] = write("policy.json", v)
	}
	env := config.OSEnv()
	env.Lookup = func(k string) (string, bool) { v, ok := all[k]; return v, ok }
	return env
}

func TestServeRefusesPlaintextSecrets(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"ARCANE_API_KEY", "ARCANE_MCP_TOKEN"} {
		var errOut bytes.Buffer
		env := serveEnv(t, map[string]string{name: "x", "@spec": serveSpec})
		if code := run(t.Context(), env, []string{"serve"}, nil, &errOut); code != exitUsage {
			t.Errorf("%s: exit = %d, want %d", name, code, exitUsage)
		}
		if !strings.Contains(errOut.String(), "use "+name+"_FILE") {
			t.Errorf("%s: stderr = %q", name, errOut.String())
		}
	}
}

func TestServeConfigErrorsExit2(t *testing.T) {
	t.Parallel()

	collide := `{"openapi":"3.1.0","paths":{"/a":{"get":{"operationId":"ListA","tags":["Environments"]}},"/b":{"get":{"operationId":"list-a","tags":["Environments"]}}}}`
	tests := []struct {
		name string
		vars map[string]string
		want string
	}{
		{"no url", map[string]string{"ARCANE_URL": "-", "@spec": serveSpec}, "ARCANE_URL is required"},
		{"missing token file", map[string]string{"@spec": serveSpec, "ARCANE_MCP_TOKEN_FILE": "/nonexistent"}, "ARCANE_MCP_TOKEN_FILE"},
		{"bad rule", map[string]string{"@spec": serveSpec, "@policy": `{"allow":["bogus:x"]}`}, "policy: invalid rule bogus:x"},
		{"unknown policy field", map[string]string{"@spec": serveSpec, "@policy": `{"alow":[]}`}, "policy"},
		{"collision", map[string]string{"@spec": collide}, "tool name collision"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var errOut bytes.Buffer
			if code := run(t.Context(), serveEnv(t, tt.vars), []string{"serve"}, nil, &errOut); code != exitUsage {
				t.Errorf("exit = %d, want %d (stderr %q)", code, exitUsage, errOut.String())
			}
			if !strings.Contains(errOut.String(), tt.want) {
				t.Errorf("stderr = %q, want %q", errOut.String(), tt.want)
			}
			for _, secret := range []string{serveKey, serveToken} {
				if strings.Contains(errOut.String(), secret) {
					t.Errorf("stderr leaks %q", secret)
				}
			}
		})
	}
}

func TestServeSpecWaitExpires(t *testing.T) {
	t.Parallel()

	var errOut lockedBuffer
	env := serveEnv(t, map[string]string{"ARCANE_MCP_SPEC_WAIT": "100ms"})
	if code := serveCode(t, env, &errOut); code != exitFailure {
		t.Errorf("exit = %d, want %d (stderr %q)", code, exitFailure, errOut.String())
	}
	if !strings.Contains(errOut.String(), "OpenAPI spec not available") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func serveCode(t *testing.T, env config.Env, errOut *lockedBuffer) int {
	t.Helper()
	return runServe(t.Context(), env, errOut, nil)
}

// startServe runs serve in the background and returns its address and a stop
// function that returns the exit code.
func startServe(t *testing.T, env config.Env) (addr string, errOut *lockedBuffer, stop func() int) {
	t.Helper()
	errOut = &lockedBuffer{}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, env, errOut, func(a string) { ready <- a }) }()
	select {
	case addr = <-ready:
	case code := <-done:
		cancel()
		t.Fatalf("serve exited with %d before it was ready: %s", code, errOut.String())
	}
	stop = func() int {
		cancel()
		return <-done
	}
	t.Cleanup(func() { cancel() })
	return addr, errOut, stop
}

type tokenTransport struct{}

func (tokenTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+serveToken)
	return http.DefaultTransport.RoundTrip(r)
}

func TestServeEndToEndWithSpecFile(t *testing.T) {
	t.Parallel()

	var sawKey string
	arcane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawKey = r.Header.Get("X-API-Key")
		if r.URL.Path != "/api/environments" {
			t.Errorf("path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":"0"}]`)
	}))
	t.Cleanup(arcane.Close)

	addr, errOut, stop := startServe(t, serveEnv(t, map[string]string{"ARCANE_URL": arcane.URL, "@spec": serveSpec}))

	c := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	session, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: "http://" + addr + "/mcp", HTTPClient: &http.Client{Transport: tokenTransport{}},
		MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_environments"})
	if err != nil || res.IsError {
		t.Fatalf("call: %v, %+v", err, res)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; text != `[{"id":"0"}]` {
		t.Errorf("text = %q", text)
	}
	if sawKey != serveKey {
		t.Error("Arcane did not receive the API key")
	}

	if code := stop(); code != exitOK {
		t.Errorf("exit = %d, want 0", code)
	}
	logs := errOut.String()
	for _, secret := range []string{serveKey, serveToken} {
		if strings.Contains(logs, secret) {
			t.Errorf("log leaks %q", secret)
		}
	}
	for _, want := range []string{`"msg":"spec loaded"`, `"arcane_version":"3.4.2"`, `"tools":1`, `"operations":1`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, `"level":"WARN"`) {
		t.Errorf("unexpected warning:\n%s", logs)
	}
}

func TestServeFetchesSpecFromManagerAndWarnsOnOtherVersion(t *testing.T) {
	t.Parallel()

	other := strings.Replace(serveSpec, "3.4.2", "3.5.0", 1)
	arcane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/openapi.json" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, other)
	}))
	t.Cleanup(arcane.Close)

	_, errOut, stop := startServe(t, serveEnv(t, map[string]string{"ARCANE_URL": arcane.URL}))
	if code := stop(); code != exitOK {
		t.Errorf("exit = %d", code)
	}
	logs := errOut.String()
	if !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, `"arcane_version":"3.5.0"`) {
		t.Errorf("no version warning:\n%s", logs)
	}
	if !strings.Contains(logs, `"api_key_needed":false`) {
		t.Errorf("no note on the API key:\n%s", logs)
	}
}

func TestHealthcheckCommand(t *testing.T) {
	t.Parallel()

	addr, _, stop := startServe(t, serveEnv(t, map[string]string{"@spec": serveSpec}))
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"ARCANE_MCP_LISTEN": ":" + port}
	var errOut bytes.Buffer
	if code := run(t.Context(), serveEnv(t, vars), []string{"healthcheck"}, nil, &errOut); code != exitOK {
		t.Errorf("healthy server: exit = %d, stderr %q", code, errOut.String())
	}
	stop()
	errOut.Reset()
	if code := run(t.Context(), serveEnv(t, vars), []string{"healthcheck"}, nil, &errOut); code != exitFailure {
		t.Errorf("stopped server: exit = %d, want %d", code, exitFailure)
	}
	if code := run(t.Context(), serveEnv(t, map[string]string{"ARCANE_MCP_LISTEN": "nonsense"}), []string{"healthcheck"}, nil, &errOut); code != exitFailure {
		t.Errorf("bad address: exit = %d", code)
	}
}
