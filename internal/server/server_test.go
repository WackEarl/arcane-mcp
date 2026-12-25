package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/tools"
	"github.com/WackEarl/arcane-mcp/internal/upstream"
)

const (
	canaryKey    = "canary-key-0123456789"
	canaryToken  = "canary-token-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	canaryToken2 = "canary-token-bbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

const spec = `{"openapi":"3.1.0","info":{"version":"3.4.2"},"servers":[{"url":"/api"}],"paths":{
 "/environments/{id}/containers":{"get":{"operationId":"ListContainers","tags":["Containers"],"parameters":[
   {"name":"id","in":"path","required":true,"schema":{"type":"string"}},
   {"name":"limit","in":"query","schema":{"type":"integer"}}]}},
 "/environments/{id}/containers/{cid}":{"delete":{"operationId":"DeleteContainer","tags":["Containers"],"parameters":[
   {"name":"id","in":"path","required":true,"schema":{"type":"string"}},
   {"name":"cid","in":"path","required":true,"schema":{"type":"string"}}]}},
 "/environments/{id}/containers/{cid}/logs/download":{"get":{"operationId":"ContainerLogsDownload","tags":["Containers"],"parameters":[
   {"name":"id","in":"path","required":true,"schema":{"type":"string"}},
   {"name":"cid","in":"path","required":true,"schema":{"type":"string"}}]}},
 "/users":{"get":{"operationId":"ListUsers","tags":["Users"]}}
}}`

// syncBuffer is a log sink that several goroutines may write.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type env struct {
	url      string // of the MCP server
	logs     *syncBuffer
	requests *sync.Map // path -> count of requests Arcane saw
	arcane   *httptest.Server
}

func (e *env) arcaneRequests() int {
	n := 0
	e.requests.Range(func(_, v any) bool { n += v.(int); return true })
	return n
}

type setup struct {
	mode    policy.Mode
	handler http.HandlerFunc // fake Arcane
	maxText int64
}

func start(t *testing.T, s setup) *env {
	t.Helper()
	e := &env{logs: &syncBuffer{}, requests: &sync.Map{}}
	var mu sync.Mutex
	counts := map[string]int{}
	e.arcane = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		e.requests.Store(r.URL.Path, counts[r.URL.Path])
		mu.Unlock()
		s.handler(w, r)
	}))
	t.Cleanup(e.arcane.Close)

	if s.mode == "" {
		s.mode = policy.ReadOnly
	}
	if s.maxText == 0 {
		s.maxText = 100 << 10
	}
	doc, err := openapi.Parse([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Default(s.mode)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := tools.Build(doc, pol)
	if err != nil {
		t.Fatal(err)
	}
	client, err := upstream.New(upstream.Options{
		BaseURL: e.arcane.URL, Prefix: upstream.Prefix(doc.BasePath), APIKey: canaryKey, Mode: s.mode,
		CallTimeout: 5 * time.Second, MaxJSONBytes: 64 << 10, MaxTextBytes: s.maxText, MaxInflight: 4,
		Version: "test", Redactor: redact.New([]string{canaryKey, canaryToken, canaryToken2}, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := New(Options{
		Table: tbl, Caller: client, Tokens: []string{canaryToken, canaryToken2}, Mode: s.mode,
		Version: "test", CallTimeout: 5 * time.Second, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(srv.Handler())
	t.Cleanup(front.Close)
	e.url = front.URL
	return e
}

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

func (e *env) connect(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	session, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             e.url + "/mcp",
		HTTPClient:           &http.Client{Transport: bearerTransport{token}},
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

func jsonOK(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}
}

func TestBearer(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: jsonOK(`[]`)})
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`

	post := func(auth string, set bool) *http.Response {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/mcp", strings.NewReader(init))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if set {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	for name, tc := range map[string]struct {
		auth string
		set  bool
	}{
		"no header":       {"", false},
		"empty header":    {"", true},
		"wrong token":     {"Bearer wrong", true},
		"almost":          {"Bearer " + canaryToken[:len(canaryToken)-1], true},
		"empty token":     {"Bearer ", true},
		"scheme only":     {"Bearer", true},
		"basic":           {"Basic " + canaryToken, true},
		"token only":      {canaryToken, true},
		"suffix appended": {"Bearer " + canaryToken + "x", true},
	} {
		resp := post(tc.auth, tc.set)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Bearer" ||
			strings.TrimSpace(string(body)) != "unauthorized" {
			t.Errorf("%s: status %d, header %q, body %q", name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"), body)
		}
	}
	if n := e.arcaneRequests(); n != 0 {
		t.Errorf("%d requests reached Arcane without authentication", n)
	}

	for _, tok := range []string{canaryToken, canaryToken2} {
		if resp := post("bearer "+tok, true); resp.StatusCode != http.StatusOK {
			t.Errorf("valid token %q...: status %d", tok[:14], resp.StatusCode)
		}
		tl, err := e.connect(t, tok).ListTools(t.Context(), nil)
		if err != nil || len(tl.Tools) == 0 {
			t.Errorf("tools/list = %v, %v", tl, err)
		}
	}
}

func TestHealthz(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: jsonOK(`[]`)})
	resp, err := http.Get(e.url + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != `{"status":"ok","tools":2,"mode":"read-only"}` {
		t.Errorf("healthz = %d %q", resp.StatusCode, body)
	}
	for _, leak := range []string{e.arcane.URL, "3.4.2", "127.0.0.1"} {
		if strings.Contains(string(body), leak) {
			t.Errorf("healthz leaks %q", leak)
		}
	}
	if e.arcaneRequests() != 0 {
		t.Error("healthz called Arcane")
	}
}

func TestToolsListAndAnnotations(t *testing.T) {
	t.Parallel()

	ro := start(t, setup{handler: jsonOK(`[]`)})
	tl, err := ro.connect(t, canaryToken).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tl.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
			t.Errorf("%s: annotations = %+v", tool.Name, tool.Annotations)
		}
	}
	if got, want := strings.Join(names, ","), "container_logs_download,list_containers"; got != want {
		t.Errorf("read-only tools = %s, want %s", got, want)
	}

	rw := start(t, setup{mode: policy.ReadWrite, handler: jsonOK(`[]`)})
	tl, err = rw.connect(t, canaryToken).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tl.Tools {
		if tool.Name == "delete_container" {
			a := tool.Annotations
			if a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint || !a.IdempotentHint {
				t.Errorf("delete annotations = %+v", a)
			}
			return
		}
	}
	t.Error("delete_container missing in read-write mode")
}

func TestCallListContainers(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: jsonOK(`[{"Id":"abc"}]`)})
	s := e.connect(t, canaryToken)
	out, isErr := call(t, s, "list_containers", map[string]any{"id": "0", "limit": 5})
	if isErr || out != `[{"Id":"abc"}]` {
		t.Errorf("out = %q, isError = %v", out, isErr)
	}
	// Failures are tool errors, not protocol errors.
	for name, args := range map[string]map[string]any{
		"traversal": {"id": "../users"},
		"unknown":   {"id": "0", "x": 1},
		"missing":   {},
	} {
		before := e.arcaneRequests()
		out, isErr := call(t, s, "list_containers", args)
		if !isErr || out == "" {
			t.Errorf("%s: out = %q, isError = %v", name, out, isErr)
		}
		if e.arcaneRequests() != before {
			t.Errorf("%s: a request reached Arcane", name)
		}
	}
}

func TestLogDownload(t *testing.T) {
	t.Parallel()

	var full strings.Builder
	for i := range 600 << 10 / 20 {
		fmt.Fprintf(&full, "line %011d ok\n", i)
	}
	e := start(t, setup{maxText: 100 << 10, handler: func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/gzip/"):
			w.Header().Set("Content-Type", "application/gzip")
			fmt.Fprint(w, "\x1f\x8b")
		case strings.Contains(r.URL.Path, "/missing/"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
		default:
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, full.String())
		}
	}})
	s := e.connect(t, canaryToken)

	out, isErr := call(t, s, "container_logs_download", map[string]any{"id": "0", "cid": "abc"})
	if isErr {
		t.Fatalf("error: %s", out)
	}
	head, body, _ := strings.Cut(out, "\n")
	if !strings.HasPrefix(head, "[truncated: showing last") || len(body) > 100<<10 {
		t.Errorf("head = %q, body = %d bytes", head, len(body))
	}
	if !strings.HasSuffix(out, "ok\n") || !strings.Contains(out, fmt.Sprintf("line %011d ok", 600<<10/20-1)) {
		t.Error("the end of the log is missing")
	}
	if strings.Contains(out, "line 00000000000") {
		t.Error("the start of the log is present")
	}

	out, isErr = call(t, s, "container_logs_download", map[string]any{"id": "0", "cid": "gzip"})
	if !isErr || !strings.Contains(out, "binary download not supported") {
		t.Errorf("gzip: out = %q, isError = %v", out, isErr)
	}
}

func TestLogDownloadStatus(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":"container not found"}`)
	}})
	out, isErr := call(t, e.connect(t, canaryToken), "container_logs_download", map[string]any{"id": "0", "cid": "nope"})
	if !isErr || !strings.HasPrefix(out, "Arcane HTTP 404") {
		t.Errorf("out = %q, isError = %v", out, isErr)
	}
}

func TestRedactInAnswers(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: jsonOK(`[{"Env":["DB_PASSWORD=hunter2","PATH=/bin"],"apiKey":"abc","note":"Authorization: Bearer abc.def","k":"` + canaryKey + `"}]`)})
	out, isErr := call(t, e.connect(t, canaryToken), "list_containers", map[string]any{"id": "0"})
	if isErr {
		t.Fatal(out)
	}
	for _, leak := range []string{"hunter2", "abc.def", canaryKey, `"abc"`} {
		if strings.Contains(out, leak) {
			t.Errorf("answer leaks %q: %s", leak, out)
		}
	}
	for _, keep := range []string{"DB_PASSWORD=***", "PATH=/bin", "Bearer ***"} {
		if !strings.Contains(out, keep) {
			t.Errorf("answer lacks %q: %s", keep, out)
		}
	}
}

func TestRedactContainerConfigEndToEnd(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: jsonOK(`[{"Config":{"Env":["DB_PASS=hunter2","JWT_KEY=hunter2","SMTP_PWD=hunter2",` +
		`"DATABASE_URL=postgres://u:hunter2@h/db","PATH=/bin"],"Cmd":["redis-server","--requirepass","hunter2"]},` +
		`"Labels":{"x-api-key":"hunter2"}}]`)})
	out, isErr := call(t, e.connect(t, canaryToken), "list_containers", map[string]any{"id": "0"})
	if isErr {
		t.Fatal(out)
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("answer leaks the password: %s", out)
	}
	for _, want := range []string{"PATH=/bin", "DB_PASS=***", "postgres://u:***@h/db", `"--requirepass","***"`} {
		if !strings.Contains(out, want) {
			t.Errorf("answer lacks %q: %s", want, out)
		}
	}
}

// secretFree fails if text contains the canary key or a canary token.
func secretFree(t *testing.T, what, text string) {
	t.Helper()
	for _, secret := range []string{canaryKey, canaryToken, canaryToken2} {
		if strings.Contains(text, secret) {
			t.Errorf("%s contains %q", what, secret)
		}
	}
}

func TestNoSecretsInLogs(t *testing.T) {
	t.Parallel()

	// Arcane echoes the key it received, in the body and in a header.
	e := start(t, setup{handler: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("X-API-Key"))
		if strings.Contains(r.URL.Path, "/boom") {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"error":"key %s rejected"}`, r.Header.Get("X-API-Key"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"seen":%q}]`, r.Header.Get("X-API-Key"))
	}})
	s := e.connect(t, canaryToken2)

	var answers []string
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"list_containers", map[string]any{"id": "0", "limit": 3}},
		{"list_containers", map[string]any{"id": "boom"}},
		{"list_containers", map[string]any{"id": "../x"}},
		{"list_containers", map[string]any{"id": canaryKey, "bogus": canaryToken}},
		{"container_logs_download", map[string]any{"id": "0", "cid": "boom"}},
	} {
		out, _ := call(t, s, c.tool, c.args)
		answers = append(answers, out)
	}
	// Bad requests at the HTTP level, with and without a token.
	for _, auth := range []string{"Bearer " + canaryToken, "Bearer " + canaryToken + "x", ""} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/mcp", strings.NewReader(`{broken`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", auth)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		answers = append(answers, string(body))
	}

	logs := e.logs.String()
	if !strings.Contains(logs, `"tool":"list_containers"`) {
		t.Fatalf("no tool call was logged: %s", logs)
	}
	secretFree(t, "the log", logs)
	for i, a := range answers {
		secretFree(t, fmt.Sprintf("answer %d", i), a)
	}
}

func TestNoSecretsInErrors(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"message":"denied for %s and token=%s"}`, r.Header.Get("X-API-Key"), canaryToken)
	}})
	out, isErr := call(t, e.connect(t, canaryToken), "list_containers", map[string]any{"id": "0"})
	if !isErr || !strings.HasPrefix(out, "Arcane HTTP 403: denied for ***") {
		t.Errorf("out = %q, isError = %v", out, isErr)
	}
	secretFree(t, "the error", out)
	if !strings.Contains(out, "scoped key") {
		t.Errorf("no hint about the scoped key: %q", out)
	}
	secretFree(t, "the log", e.logs.String())
}

func TestRequestBodyLimit(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: jsonOK(`[]`)})
	big := strings.Repeat("x", MaxRequestBytes+10)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, e.url+"/mcp", strings.NewReader(`{"pad":"`+big+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+canaryToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 400 {
		t.Errorf("status = %d for an oversized body", resp.StatusCode)
	}
}

func TestConcurrentToolCalls(t *testing.T) {
	t.Parallel()

	e := start(t, setup{handler: jsonOK(`[]`)})
	s := e.connect(t, canaryToken)
	var wg sync.WaitGroup
	failures := make(chan string, 20)
	for i := range 20 {
		wg.Go(func() {
			out, isErr := call(t, s, "list_containers", map[string]any{"id": strconv.Itoa(i)})
			if isErr || out != "[]" {
				failures <- out
			}
		})
	}
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Errorf("failed call: %q", f)
	}
	if n := e.arcaneRequests(); n != 20 {
		t.Errorf("Arcane saw %d requests, want 20", n)
	}
}

func TestServeShutsDown(t *testing.T) {
	t.Parallel()

	srv, err := New(Options{
		Table: mustTable(t), Caller: stubCaller{}, Tokens: []string{canaryToken}, Mode: policy.ReadOnly,
		CallTimeout: time.Second, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve returned %v after shutdown", err)
	}
}

func TestNewRequiresToken(t *testing.T) {
	t.Parallel()

	if _, err := New(Options{Table: mustTable(t), Caller: stubCaller{}, Logger: slog.Default()}); err == nil {
		t.Error("New without a token succeeded")
	}
}

type stubCaller struct{}

func (stubCaller) Call(context.Context, tools.Tool, map[string]any) (string, error) {
	return "{}", nil
}

func mustTable(t *testing.T) *tools.Table {
	t.Helper()
	doc, err := openapi.Parse([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Default(policy.ReadOnly)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := tools.Build(doc, pol)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}
