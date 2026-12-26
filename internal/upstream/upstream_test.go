package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

const testKey = "canary-key-0123456789"

const spec = `{"openapi":"3.1.0","servers":[{"url":"/api"}],"paths":{
 "/environments/{id}/containers":{"get":{"operationId":"ListContainers","tags":["Containers"],"parameters":[
   {"name":"id","in":"path","required":true,"schema":{"type":"string"}},
   {"name":"limit","in":"query","schema":{"type":"integer"}},
   {"name":"all","in":"query","schema":{"type":"boolean"}},
   {"name":"sort","in":"query","schema":{"type":"string","enum":["name","created"]}},
   {"name":"ratio","in":"query","schema":{"type":["number","null"]}},
   {"name":"status","in":"query","schema":{"type":"array","items":{"type":"string"}}}]},
  "post":{"operationId":"CreateContainer","tags":["Containers"],"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],
   "requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object"}}}}}},
 "/environments/{id}/containers/{cid}/logs/download":{"get":{"operationId":"ContainerLogsDownload","tags":["Containers"],"parameters":[
   {"name":"id","in":"path","required":true,"schema":{"type":"string"}},
   {"name":"cid","in":"path","required":true,"schema":{"type":"string"}}]}}
}}`

type fake struct {
	client   *Client
	tbl      *tools.Table
	requests atomic.Int64
	last     atomic.Pointer[http.Request]
}

func (f *fake) tool(t *testing.T, name string) tools.Tool {
	t.Helper()
	tool, ok := f.tbl.Lookup(name)
	if !ok {
		t.Fatalf("tool %s missing", name)
	}
	return tool
}

func newFake(t *testing.T, mode policy.Mode, h http.HandlerFunc, mod func(*Options)) *fake {
	t.Helper()
	f := &fake{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		f.last.Store(r)
		h(w, r)
	}))
	t.Cleanup(srv.Close)

	doc, err := openapi.Parse([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Default(policy.ReadOnly)
	if err != nil {
		t.Fatal(err)
	}
	if f.tbl, err = tools.Build(doc, pol); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		BaseURL: srv.URL, Prefix: Prefix(doc.BasePath), APIKey: testKey, Mode: mode,
		CallTimeout: 5 * time.Second, MaxJSONBytes: 1 << 10, MaxTextBytes: 1 << 10, MaxInflight: 4,
		Version: "test", Redactor: redact.New([]string{testKey}, nil),
	}
	if mod != nil {
		mod(&opts)
	}
	if f.client, err = New(opts); err != nil {
		t.Fatal(err)
	}
	return f
}

func jsonHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}
}

func TestCallBuildsTheRequest(t *testing.T) {
	t.Parallel()

	f := newFake(t, policy.ReadOnly, jsonHandler(`[{"Id":"a"}]`), nil)
	out, err := f.client.Call(t.Context(), f.tool(t, "list_containers"), map[string]any{
		"id": "0", "limit": float64(5), "all": true, "sort": "name", "ratio": 0.5, "status": []any{"running", "exited"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out != `[{"Id":"a"}]` {
		t.Errorf("out = %q", out)
	}
	r := f.last.Load()
	if r.Method != http.MethodGet || r.URL.Path != "/api/environments/0/containers" {
		t.Errorf("request = %s %s", r.Method, r.URL)
	}
	want := map[string][]string{"limit": {"5"}, "all": {"true"}, "sort": {"name"}, "ratio": {"0.5"}, "status": {"running", "exited"}}
	if diff := cmp.Diff(want, map[string][]string(r.URL.Query())); diff != "" {
		t.Errorf("query (-want +got):\n%s", diff)
	}
	if r.Header.Get("X-API-Key") != testKey || r.Header.Get("User-Agent") != "arcane-mcp/test" ||
		r.Header.Get("Accept") != "application/json, text/plain" {
		t.Errorf("headers = %v", r.Header)
	}
}

func TestPathParam(t *testing.T) {
	t.Parallel()

	f := newFake(t, policy.ReadOnly, jsonHandler(`{}`), nil)
	tool := f.tool(t, "list_containers")
	bad := []string{"../users", "a/b", "%2e%2e", "", ".", "..", "a\\b", "a?b", "a#b", "a b", "a\nb", "a\x00b", "é", strings.Repeat("a", 257)}
	for _, id := range bad {
		_, err := f.client.Call(t.Context(), tool, map[string]any{"id": id})
		if _, ok := errors.AsType[*ArgError](err); !ok {
			t.Errorf("id %q: err = %v, want ArgError", id, err)
		}
	}
	if _, err := f.client.Call(t.Context(), tool, map[string]any{"id": 3.5}); err == nil {
		t.Error("a fractional number was accepted as a path value")
	}
	if _, err := f.client.Call(t.Context(), tool, map[string]any{"id": []any{"a"}}); err == nil {
		t.Error("an array was accepted as a path value")
	}
	if _, err := f.client.Call(t.Context(), tool, map[string]any{}); err == nil {
		t.Error("a missing path value was accepted")
	}
	if n := f.requests.Load(); n != 0 {
		t.Fatalf("%d requests reached Arcane, want 0", n)
	}

	for _, id := range []string{"0", "my-container_1.x", "a:b@c+d=e~f", strings.Repeat("a", 256)} {
		if _, err := f.client.Call(t.Context(), tool, map[string]any{"id": id}); err != nil {
			t.Errorf("id %q: %v", id, err)
		}
	}
	if _, err := f.client.Call(t.Context(), tool, map[string]any{"id": float64(7)}); err != nil {
		t.Errorf("numeric id: %v", err)
	}
	if got := f.last.Load().URL.Path; got != "/api/environments/7/containers" {
		t.Errorf("path = %q", got)
	}
}

func TestPathParamDoesNotSplitPath(t *testing.T) {
	t.Parallel()

	// What passes the validation arrives as exactly one segment.
	f := newFake(t, policy.ReadOnly, jsonHandler(`{}`), nil)
	if _, err := f.client.Call(t.Context(), f.tool(t, "list_containers"), map[string]any{"id": "a:b@c"}); err != nil {
		t.Fatal(err)
	}
	if got := f.last.Load().URL.EscapedPath(); got != "/api/environments/a:b@c/containers" {
		t.Errorf("escaped path = %q", got)
	}
}

func TestQueryValidation(t *testing.T) {
	t.Parallel()

	f := newFake(t, policy.ReadOnly, jsonHandler(`{}`), nil)
	tool := f.tool(t, "list_containers")
	bad := map[string]map[string]any{
		"unknown argument": {"id": "0", "nope": 1},
		"body on a get":    {"id": "0", "body": map[string]any{}},
		"integer as text":  {"id": "0", "limit": "5"},
		"fraction as int":  {"id": "0", "limit": 5.5},
		"bool as text":     {"id": "0", "all": "yes"},
		"enum":             {"id": "0", "sort": "size"},
		"object":           {"id": "0", "sort": map[string]any{}},
		"array for scalar": {"id": "0", "limit": []any{float64(1)}},
		"bad array item":   {"id": "0", "status": []any{float64(1)}},
	}
	for name, args := range bad {
		if _, err := f.client.Call(t.Context(), tool, args); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if n := f.requests.Load(); n != 0 {
		t.Errorf("%d requests reached Arcane, want 0", n)
	}
	// null means omitted; a single value for an array parameter is one element.
	if _, err := f.client.Call(t.Context(), tool, map[string]any{"id": "0", "limit": nil, "status": "running"}); err != nil {
		t.Fatal(err)
	}
	if got := f.last.Load().URL.RawQuery; got != "status=running" {
		t.Errorf("query = %q", got)
	}
}

func TestReadOnlyClient(t *testing.T) {
	t.Parallel()

	f := newFake(t, policy.ReadOnly, jsonHandler(`{}`), nil)
	// A writing tool that was smuggled past the tool table.
	post := f.tool(t, "list_containers")
	post.Class = policy.ClassWrite
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		post.Op.Method = method
		_, err := f.client.Call(t.Context(), post, map[string]any{"id": "0"})
		if ce, ok := errors.AsType[*CallError](err); !ok || ce.Msg != "read-only mode" {
			t.Errorf("%s: err = %v, want read-only mode", method, err)
		}
	}
	if _, err := f.client.Do(t.Context(), "POST", "/x", nil, nil); err == nil || err.Error() != "read-only mode" {
		t.Errorf("Do POST: err = %v", err)
	}
	if n := f.requests.Load(); n != 0 {
		t.Fatalf("%d requests reached Arcane, want 0", n)
	}
}

func TestLogDownload(t *testing.T) {
	t.Parallel()

	log := &strings.Builder{}
	for i := range 600 << 10 / 20 {
		fmt.Fprintf(log, "line %011d ok\n", i) // 20 bytes each
	}
	full := log.String()
	f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, full)
	}, func(o *Options) { o.MaxTextBytes = 100 << 10 })

	out, err := f.client.Call(t.Context(), f.tool(t, "container_logs_download"), map[string]any{"id": "0", "cid": "abc"})
	if err != nil {
		t.Fatal(err)
	}
	head, body, _ := strings.Cut(out, "\n")
	if want := fmt.Sprintf("[truncated: showing last %d of %d bytes]", 100<<10, len(full)); head != want {
		t.Errorf("head = %q, want %q", head, want)
	}
	if len(body) != 100<<10 || !strings.HasSuffix(body, "ok\n") || !strings.HasSuffix(full, body) {
		t.Errorf("body is not the end of the log: %d bytes", len(body))
	}
	if strings.Contains(out, "line 00000000000") {
		t.Error("the start of the log is included")
	}
	if got := f.last.Load().URL.Path; got != "/api/environments/0/containers/abc/logs/download" {
		t.Errorf("path = %q", got)
	}
}

func TestLogDownloadSmallIsComplete(t *testing.T) {
	t.Parallel()

	f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "hello-arcane-log\n")
	}, nil)
	out, err := f.client.Call(t.Context(), f.tool(t, "container_logs_download"), map[string]any{"id": "0", "cid": "abc"})
	if err != nil || out != "hello-arcane-log\n" {
		t.Errorf("out = %q, err = %v", out, err)
	}
}

func TestLogDownloadBinaryAndErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"gzip", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/gzip")
			fmt.Fprint(w, "\x1f\x8b")
		}, "binary download not supported"},
		{"octet-stream", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
		}, "binary download not supported"},
		{"404", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"success":false,"error":"container not found"}`)
		}, "Arcane HTTP 404: container not found"},
		{"404 without body", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, "Arcane HTTP 404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, policy.ReadOnly, tt.handler, nil)
			_, err := f.client.Call(t.Context(), f.tool(t, "container_logs_download"), map[string]any{"id": "0", "cid": "abc"})
			if ce, ok := errors.AsType[*CallError](err); !ok || !strings.HasPrefix(ce.Msg, tt.want) {
				t.Errorf("err = %v, want prefix %q", err, tt.want)
			}
		})
	}
}

func TestStatusErrors(t *testing.T) {
	t.Parallel()

	// The secret is only marked by the name of its field.
	env := `{"envContent":"canary-env ` + strings.Repeat("x", maxErrorBody) + `"}`
	fits := `{"error":"boom","pad":""}`
	fits = strings.Replace(fits, `""`, `"`+strings.Repeat("x", maxErrorBody-len(fits))+`"`, 1)
	tests := []struct {
		name   string
		status int
		body   string
		want   string
		// contentType is guessed by net/http if empty.
		contentType string
		// abort breaks the connection after the body.
		abort bool
	}{
		{"forbidden hint", 403, `{"message":"nope"}`, "Arcane HTTP 403: nope; the Arcane API key lacks permission for this operation (scoped key)", "", false},
		{"unauthorized hint", 401, ``, "Arcane HTTP 401; the Arcane API key lacks permission for this operation (scoped key)", "", false},
		{"detail field", 422, `{"title":"Unprocessable","detail":"bad value"}`, "Arcane HTTP 422: bad value", "", false},
		{"plain text", 500, `boom`, "Arcane HTTP 500: boom", "", false},
		{"secret in the message", 500, `{"error":"failed with key ` + testKey + ` and DB_PASSWORD=hunter2"}`, "Arcane HTTP 500: failed with key *** and DB_PASSWORD=***", "", false},
		{"redirect is not followed", 302, ``, "Arcane HTTP 302", "", false},
		{"long message is cut", 500, `{"error":"` + strings.Repeat("é", 600) + `"}`, "Arcane HTTP 500: " + strings.Repeat("é", 500), "", false},
		{"cut JSON", 422, env, "Arcane HTTP 422", "application/json", false},
		{"cut JSON forbidden", 403, env, "Arcane HTTP 403; the Arcane API key lacks permission for this operation (scoped key)", "application/json", false},
		{"cut JSON by its first character", 422, " \n" + env, "Arcane HTTP 422", "text/plain", false},
		{"cut JSON array", 422, "[" + env + "]", "Arcane HTTP 422", "text/plain", false},
		{"cut JSON by its type", 422, `"` + strings.Repeat("x", maxErrorBody) + `"`, "Arcane HTTP 422", "application/problem+json", false},
		{"JSON of exactly the limit", 422, fits, "Arcane HTTP 422: boom", "application/json", false},
		{"cut plain text", 500, strings.Repeat("x", maxErrorBody+1), "Arcane HTTP 500: " + strings.Repeat("x", 500), "text/plain", false},
		{"connection breaks in JSON", 422, `{"envContent":"canary-env`, "Arcane HTTP 422", "application/json", true},
		{"connection breaks in plain text", 500, "boom", "Arcane HTTP 500: boom", "text/plain", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, _ *http.Request) {
				if tt.contentType != "" {
					w.Header().Set("Content-Type", tt.contentType)
				}
				if tt.status == 302 {
					w.Header().Set("Location", "http://elsewhere.invalid/")
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
				if tt.abort {
					_ = http.NewResponseController(w).Flush()
					panic(http.ErrAbortHandler)
				}
			}, nil)
			_, err := f.client.Call(t.Context(), f.tool(t, "list_containers"), map[string]any{"id": "0"})
			if err == nil || err.Error() != tt.want {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
			if f.requests.Load() != 1 {
				t.Errorf("requests = %d, want 1 (no redirect followed)", f.requests.Load())
			}
		})
	}
}

func TestJSONLimitAndRedaction(t *testing.T) {
	t.Parallel()

	f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("limit") == "1" {
			fmt.Fprintf(w, `{"Env":["DB_PASSWORD=hunter2","PATH=/bin"],"apiKey":"abc","leak":%q}`, testKey)
			return
		}
		fmt.Fprintf(w, `{"pad":%q}`, strings.Repeat("x", 2000))
	}, nil)
	tool := f.tool(t, "list_containers")

	out, err := f.client.Call(t.Context(), tool, map[string]any{"id": "0", "limit": float64(1)})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"Env":["DB_PASSWORD=***","PATH=/bin"],"apiKey":"***","leak":"***"}`; out != want {
		t.Errorf("out = %s, want %s", out, want)
	}
	_, err = f.client.Call(t.Context(), tool, map[string]any{"id": "0"})
	if err == nil || err.Error() != "response too large, narrow the request (limit/start/filters)" {
		t.Errorf("err = %v", err)
	}
}

func TestNoContentAndEmpty(t *testing.T) {
	t.Parallel()

	for name, h := range map[string]http.HandlerFunc{
		"204":        func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		"empty json": jsonHandler(``),
	} {
		f := newFake(t, policy.ReadOnly, h, nil)
		if out, err := f.client.Call(t.Context(), f.tool(t, "list_containers"), map[string]any{"id": "0"}); err != nil || out != "ok" {
			t.Errorf("%s: out = %q, err = %v", name, out, err)
		}
	}
}

func TestUnreachable(t *testing.T) {
	t.Parallel()

	f := newFake(t, policy.ReadOnly, jsonHandler(`{}`), func(o *Options) { o.BaseURL = "http://127.0.0.1:1" })
	_, err := f.client.Call(t.Context(), f.tool(t, "list_containers"), map[string]any{"id": "0"})
	if err == nil || err.Error() != "Arcane unreachable: connection failed" {
		t.Errorf("err = %v", err)
	}
}

func TestTimeoutAndCancel(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	f := newFake(t, policy.ReadOnly, func(http.ResponseWriter, *http.Request) { <-release }, func(o *Options) { o.CallTimeout = 50 * time.Millisecond })
	t.Cleanup(func() { close(release) })
	_, err := f.client.Call(t.Context(), f.tool(t, "list_containers"), map[string]any{"id": "0"})
	if err == nil || err.Error() != "Arcane unreachable: timeout" {
		t.Errorf("err = %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = f.client.Call(ctx, f.tool(t, "list_containers"), map[string]any{"id": "0"})
	if err == nil || !strings.Contains(err.Error(), "call canceled") {
		t.Errorf("canceled: err = %v", err)
	}
}

func TestInflightLimitAndWaitCountsToTimeout(t *testing.T) {
	t.Parallel()

	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}, func(o *Options) { o.MaxInflight = 1; o.CallTimeout = 5 * time.Second })
	tool := f.tool(t, "list_containers")

	first := make(chan error, 1)
	go func() {
		_, err := f.client.Call(t.Context(), tool, map[string]any{"id": "0"})
		first <- err
	}()
	<-entered
	// The slot is taken: the second call waits and gives up at its limit.
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := f.client.Call(ctx, tool, map[string]any{"id": "0"})
	if err == nil || err.Error() != "Arcane busy: timeout" {
		t.Errorf("second call: err = %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Errorf("first call: %v", err)
	}
	if n := f.requests.Load(); n != 1 {
		t.Errorf("requests = %d, want 1", n)
	}
}

func TestConcurrentCalls(t *testing.T) {
	t.Parallel()

	var running, peak atomic.Int64
	f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, _ *http.Request) {
		n := running.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond) // keeps requests overlapping; not a synchronization
		running.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}, func(o *Options) { o.MaxInflight = 3 })
	tool := f.tool(t, "list_containers")

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 20 {
		wg.Go(func() {
			_, err := f.client.Call(t.Context(), tool, map[string]any{"id": "0"})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if got := f.requests.Load(); got != 20 {
		t.Errorf("requests = %d, want 20", got)
	}
	if p := peak.Load(); p > 3 {
		t.Errorf("peak concurrency = %d, want <= 3", p)
	}
}

func TestPrefix(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"": "/api", "/": "/api", "/api": "/api", "/v1/api": "/v1/api"} {
		if got := Prefix(in); got != want {
			t.Errorf("Prefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadTail(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		in        string
		limit     int64
		want      string
		wantTotal int64
	}{
		{"fits", "abcdef", 10, "abcdef", 6},
		{"exact", "abcdef", 6, "abcdef", 6},
		{"cut", "abcdef", 3, "def", 6},
		{"empty", "", 3, "", 0},
		{"no partial rune", "aéb", 2, "b", 4},
		{"large", strings.Repeat("x", 200<<10) + "END", 10, "xxxxxxxEND", 200<<10 + 3},
	}
	for _, tt := range tests {
		got, total, err := readTail(strings.NewReader(tt.in), tt.limit)
		if err != nil || string(got) != tt.want || total != tt.wantTotal {
			t.Errorf("%s: got %q, %d, %v; want %q, %d", tt.name, got, total, err, tt.want, tt.wantTotal)
		}
	}
}

func TestNoRedirectFollowedWithKey(t *testing.T) {
	t.Parallel()

	var other atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
	t.Cleanup(sink.Close)
	f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL, http.StatusFound)
	}, nil)
	if _, err := f.client.Call(t.Context(), f.tool(t, "list_containers"), map[string]any{"id": "0"}); err == nil {
		t.Error("a redirect was treated as success")
	}
	if other.Load() != 0 {
		t.Error("the redirect target was contacted")
	}
}
