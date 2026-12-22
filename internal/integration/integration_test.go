//go:build integration

// Package integration tests arcane-mcp against a real Arcane v3.4.2 manager.
//
// It is built only with the integration tag and needs a running manager:
//
//	ARCANE_URL                 base URL of the manager, e.g. http://127.0.0.1:3552
//	ARCANE_API_KEY_FILE        file with an admin API key of the manager
//	ARCANE_TEST_CONTAINER      name of a running container whose log holds
//	                           the line hello-arcane-log
//
// The CI job "integration" sets all of this up.
package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/WackEarl/arcane-mcp/internal/app"
	"github.com/WackEarl/arcane-mcp/internal/config"
)

const token = "integration-token-0123456789abcdefghij"

type bearer struct{}

func (bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return http.DefaultTransport.RoundTrip(r)
}

func requireEnv(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set", name)
	}
	return v
}

// startService runs `arcane-mcp serve` in this process against the real
// manager (the spec is fetched live, not read from the fixture) and returns
// a connected MCP client session.
func startService(t *testing.T) *mcp.ClientSession {
	t.Helper()
	url := requireEnv(t, "ARCANE_URL")
	keyFile := requireEnv(t, "ARCANE_API_KEY_FILE")
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{
		"ARCANE_URL":            url,
		"ARCANE_API_KEY_FILE":   keyFile,
		"ARCANE_MCP_TOKEN_FILE": tokenFile,
		"ARCANE_MCP_LISTEN":     "127.0.0.1:0",
		"ARCANE_MCP_SPEC_WAIT":  "60s",
	}
	env := config.OSEnv()
	env.Lookup = func(k string) (string, bool) { v, ok := vars[k]; return v, ok }

	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan int, 1)
	stderr := &logBuffer{}
	go func() {
		done <- app.Serve(ctx, env, "integration", stderr, func(a string) { ready <- a })
	}()
	var addr string
	select {
	case addr = <-ready:
	case code := <-done:
		cancel()
		t.Fatalf("serve exited with %d: %s", code, stderr.String())
	}
	t.Cleanup(func() {
		cancel()
		if code := <-done; code != app.ExitOK {
			t.Errorf("serve exit code %d", code)
		}
	})

	client := mcp.NewClient(&mcp.Implementation{Name: "integration", Version: "0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "http://" + addr + "/mcp",
		HTTPClient:           &http.Client{Transport: bearer{}},
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func call(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String(), res.IsError
}

// objects returns every JSON object nested anywhere in the document.
func objects(t *testing.T, text string) []map[string]any {
	t.Helper()
	var doc any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("the answer is not JSON: %v\n%.300s", err, text)
	}
	var out []map[string]any
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			out = append(out, x)
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(doc)
	return out
}

func TestAgainstRealManager(t *testing.T) {
	container := requireEnv(t, "ARCANE_TEST_CONTAINER")
	s := startService(t)

	tl, err := s.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range tl.Tools {
		names[tool.Name] = true
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("tool %s is not read-only", tool.Name)
		}
		if !strings.Contains(tool.Description, "Arcane GET ") {
			t.Errorf("tool %s is not bound to a GET operation: %q", tool.Name, tool.Description)
		}
	}
	for _, want := range []string{"list_containers", "download_container_logs", "list_environments"} {
		if !names[want] {
			t.Errorf("tools/list lacks %s", want)
		}
	}
	// Tools of denied tags do not exist.
	for _, denied := range []string{"list_users", "list_roles", "list_api_keys", "get_settings", "list_container_registries", "list_webhooks"} {
		if names[denied] {
			t.Errorf("tools/list has the denied tool %s", denied)
		}
	}
	t.Logf("%d tools", len(tl.Tools))

	// list_environments returns the local environment 0.
	out, isErr := call(t, s, "list_environments", nil)
	if isErr {
		t.Fatalf("list_environments: %s", out)
	}
	found := false
	for _, o := range objects(t, out) {
		found = found || stringField(o, "id") == "0"
	}
	if !found {
		t.Errorf("environment 0 is not in the answer: %.500s", out)
	}

	// The container list of environment 0 holds the test container.
	out, isErr = call(t, s, "list_containers", map[string]any{"id": "0"})
	if isErr {
		t.Fatalf("list_containers: %s", out)
	}
	containerID := ""
	for _, o := range objects(t, out) {
		if id := stringField(o, "id"); id != "" && strings.Contains(strings.ToLower(nameFields(t, o)), container) {
			containerID = id
		}
	}
	if containerID == "" {
		t.Fatalf("the test container %q is not in the answer: %.800s", container, out)
	}

	// The log download returns the log line.
	out, isErr = call(t, s, "download_container_logs", map[string]any{"id": "0", "containerId": containerID})
	if isErr {
		t.Fatalf("download_container_logs: %s", out)
	}
	if !strings.Contains(out, "hello-arcane-log") {
		t.Errorf("the log lacks hello-arcane-log: %.500s", out)
	}

	// A path value that tries to leave its segment is refused, no request.
	out, isErr = call(t, s, "list_containers", map[string]any{"id": "../users"})
	if !isErr {
		t.Errorf("id=../users was not refused: %.300s", out)
	}

	// A tool of a denied tag cannot be called.
	if _, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_users"}); err == nil {
		t.Error("list_users can be called")
	}
}

// stringField returns the string value of a key, ignoring the key's case.
func stringField(o map[string]any, key string) string {
	for k, v := range o {
		if strings.EqualFold(k, key) {
			s, _ := v.(string)
			return s
		}
	}
	return ""
}

// nameFields joins the JSON of every field whose key contains "name".
func nameFields(t *testing.T, o map[string]any) string {
	t.Helper()
	var parts []string
	for k, v := range o {
		if strings.Contains(strings.ToLower(k), "name") {
			parts = append(parts, toJSON(t, v))
		}
	}
	return strings.Join(parts, " ")
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// logBuffer lets the service goroutine write while the test reads.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
