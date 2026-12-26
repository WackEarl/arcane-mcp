package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// seen is one request as the fake Arcane got it.
type seen struct {
	method, path, query, body, contentType, key string
}

type catalogFake struct {
	client *Client
	tbl    *tools.Table
	mu     sync.Mutex
	got    []seen
}

func (f *catalogFake) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func fixtureTable(t *testing.T) *tools.Table {
	t.Helper()
	doc, err := openapi.LoadFile("../../testdata/openapi-v3.4.2.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Default(policy.ReadWriteDelete)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := tools.Build(doc, pol)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

// newCatalogFake serves every catalog tool of the real spec against h; a nil
// h answers {} or, for a stream, the done line.
func newCatalogFake(t *testing.T, mode policy.Mode, h http.HandlerFunc, mod func(*Options)) *catalogFake {
	t.Helper()
	f := &catalogFake{tbl: fixtureTable(t)}
	if h == nil {
		h = func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.Header.Get("Accept"), jsonStream) {
				w.Header().Set("Content-Type", jsonStream)
				fmt.Fprintln(w, `{"done":true}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{}`)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.got = append(f.got, seen{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: string(body),
			contentType: r.Header.Get("Content-Type"), key: r.Header.Get("X-API-Key"),
		})
		f.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	opts := Options{
		BaseURL: srv.URL, Prefix: "/api", APIKey: testKey, Mode: mode,
		CallTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		MaxJSONBytes: 64 << 10, MaxTextBytes: 64 << 10, MaxInflight: 4,
		Version: "test", Redactor: redact.New([]string{testKey}, nil),
	}
	if mod != nil {
		mod(&opts)
	}
	var err error
	if f.client, err = New(opts); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *catalogFake) call(t *testing.T, name string, args map[string]any) (string, error) {
	t.Helper()
	tool, ok := f.tbl.Lookup(name)
	if !ok {
		t.Fatalf("tool %s missing", name)
	}
	return f.client.Call(t.Context(), tool, args)
}

type args = map[string]any

func TestCatalogRequests(t *testing.T) {
	t.Parallel()

	const env = "/api/agents/0"
	container := args{"id": "0", "containerId": "c1"}
	project := args{"id": "0", "projectId": "p1"}
	with := func(base args, extra args) args {
		out := args{}
		maps.Copy(out, base)
		maps.Copy(out, extra)
		return out
	}
	tests := []struct {
		tool                      string
		args                      args
		method, path, query, body string
	}{
		{"start_container", container, "POST", env + "/containers/c1", "action=start", ""},
		{"stop_container", container, "POST", env + "/containers/c1", "action=stop", ""},
		{"restart_container", container, "POST", env + "/containers/c1", "action=restart", ""},
		{"redeploy_container", container, "POST", env + "/containers/c1/redeploy", "", ""},
		{"update_container", with(container, args{"async": true}), "POST", env + "/containers/c1/update", "async=true", ""},
		{"pull_image", args{"id": "0", "body": args{"imageName": "alpine", "tag": "3"}}, "POST", env + "/images/pull", "", `{"imageName":"alpine","tag":"3"}`},
		{"check_images", args{"id": "0", "action": "batch", "body": args{"imageRefs": []any{"alpine:3"}}}, "POST", env + "/images/updates/check", "action=batch", `{"imageRefs":["alpine:3"]}`},
		{"sync_environment", args{"id": "0"}, "POST", env + "/sync", "", ""},
		{"deploy_project", with(project, args{"body": args{"forceRecreate": true}}), "POST", env + "/projects/p1/deploy", "action=up", `{"forceRecreate":true}`},
		{"redeploy_project", project, "POST", env + "/projects/p1/deploy", "action=redeploy", ""},
		{"pull_project_images", project, "POST", env + "/projects/p1/deploy", "action=pull", ""},
		{"restart_project", with(project, args{"services": []any{"web"}}), "POST", env + "/projects/p1", "action=restart&services=web", ""},
		{"update_project_services", project, "POST", env + "/projects/p1", "action=updateservices", ""},
		{"update_project", with(project, args{"body": args{"name": "n"}}), "PATCH", env + "/projects/p1", "", `{"name":"n"}`},
		{"create_project", args{"id": "0", "name": "n", "composeContent": "services: {}"}, "POST", env + "/projects", "", "multipart"},
		{"create_network", args{"id": "0", "body": args{"name": "net"}}, "POST", env + "/networks", "", `{"name":"net"}`},
		{"create_volume", args{"id": "0", "body": args{"name": "vol"}}, "POST", env + "/volumes", "", `{"name":"vol"}`},
		{"delete_container", with(container, args{"force": true, "volumes": false}), "DELETE", env + "/containers/c1", "force=true&volumes=false", ""},
		{"delete_image", args{"id": "0", "imageId": "i1", "force": true}, "DELETE", env + "/images/i1", "force=true", ""},
		{"delete_volume", args{"id": "0", "volumeName": "v1"}, "DELETE", env + "/volumes/v1", "", ""},
		{"delete_network", args{"id": "0", "networkId": "n1"}, "DELETE", env + "/networks/n1", "", ""},
		{"delete_project", with(project, args{"body": args{"removeFiles": true}}), "DELETE", env + "/projects/p1", "", `{"removeFiles":true}`},
		{"delete_project_deployment", project, "POST", env + "/projects/p1", "action=down", ""},
		{"delete_unused_images", args{"id": "0", "dangling": true}, "POST", env + "/images/prune", "dangling=true", ""},
		{"delete_unused_networks", args{"id": "0"}, "POST", env + "/networks/prune", "", ""},
		{"delete_unused_volumes", args{"id": "0"}, "POST", env + "/volumes/prune", "", ""},
		{"delete_unused_resources", args{"id": "0", "body": args{}}, "POST", env + "/system/prune", "", `{}`},
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			t.Parallel()
			f := newCatalogFake(t, policy.ReadWriteDelete, nil, nil)
			if _, err := f.call(t, tt.tool, tt.args); err != nil {
				t.Fatal(err)
			}
			got := f.requests()
			if len(got) != 1 {
				t.Fatalf("%d requests, want 1", len(got))
			}
			r := got[0]
			body := r.body
			if strings.HasPrefix(r.contentType, "multipart/form-data") {
				body = "multipart"
			} else if body != "" && r.contentType != "application/json" {
				t.Errorf("content type = %q", r.contentType)
			}
			if r.method != tt.method || r.path != tt.path || r.query != tt.query || body != tt.body || r.key != testKey {
				t.Errorf("request = %s %s ?%s %q key ok %v,\nwant %s %s ?%s %q", r.method, r.path, r.query, body, r.key == testKey,
					tt.method, tt.path, tt.query, tt.body)
			}
		})
	}
}

// refused expects a tool error and that Arcane saw nothing.
func refused(t *testing.T, f *catalogFake, name string, a args) string {
	t.Helper()
	_, err := f.call(t, name, a)
	if err == nil {
		t.Errorf("%s %v: no error", name, a)
		return ""
	}
	if n := len(f.requests()); n != 0 {
		t.Errorf("%s: %d requests reached Arcane", name, n)
	}
	return err.Error()
}

func TestCatalogFixedAction(t *testing.T) {
	t.Parallel()

	f := newCatalogFake(t, policy.ReadWriteDelete, nil, nil)
	msg := refused(t, f, "start_container", args{"id": "0", "containerId": "c1", "action": "kill"})
	if msg != `unknown argument "action"` {
		t.Errorf("message = %q", msg)
	}
	refused(t, f, "pull_project_images", args{"id": "0", "projectId": "p1", "body": args{}})
}

// A path value must not turn the call into one of another fixed route.
func TestReservedPathValues(t *testing.T) {
	t.Parallel()

	f := newCatalogFake(t, policy.ReadWriteDelete, nil, nil)
	tests := []struct{ tool, param, reserved string }{
		{"start_container", "containerId", "compose"},
		{"stop_container", "containerId", "compose"},
		{"restart_container", "containerId", "compose"},
		{"restart_project", "projectId", "import"},
		{"update_project_services", "projectId", "import"},
		{"delete_project_deployment", "projectId", "import"},
	}
	for _, tt := range tests {
		_, err := f.call(t, tt.tool, args{"id": "0", tt.param: tt.reserved})
		want := fmt.Sprintf("argument %q is not a valid path value: it names another Arcane route", tt.param)
		if ae, ok := errors.AsType[*ArgError](err); !ok || ae.Msg != want || strings.Contains(ae.Msg, tt.reserved) {
			t.Errorf("%s %s=%s: err = %v, want ArgError %q", tt.tool, tt.param, tt.reserved, err, want)
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d requests reached Arcane, want 0", n)
	}

	sent := 0
	for _, tt := range tests {
		for _, value := range []string{"compose-1", "Compose", "my-import"} {
			if _, err := f.call(t, tt.tool, args{"id": "0", tt.param: value}); err != nil {
				t.Errorf("%s %s=%s: %v", tt.tool, tt.param, value, err)
			}
			sent++
		}
	}
	if n := len(f.requests()); n != sent {
		t.Errorf("%d requests reached Arcane, want %d", n, sent)
	}
}

func TestCatalogForbiddenFields(t *testing.T) {
	t.Parallel()

	const secret = "canary-credential-value"
	project := args{"id": "0", "projectId": "p1"}
	for _, tt := range []struct {
		tool, field string
		args        args
		also        []string
	}{
		{"deploy_project", "recreateVolumes", project, []string{"removeOrphans", "RecreateVolumes"}},
		{"redeploy_project", "removeOrphans", project, []string{"recreateVolumes", "REMOVEORPHANS"}},
		{"deploy_project", "build", project, []string{"Build"}},
		{"redeploy_project", "build", project, []string{"BUILD"}},
		{"update_project", "removeOverride", project, []string{"RemoveOverride"}},
		{"pull_image", "auth", args{"id": "0"}, []string{"Auth"}},
		{"pull_image", "credentials", args{"id": "0"}, []string{"Credentials"}},
		{"check_images", "credentials", args{"id": "0", "action": "all"}, []string{"CREDENTIALS"}},
	} {
		t.Run(tt.tool+"+"+tt.field, func(t *testing.T) {
			t.Parallel()
			for _, field := range append([]string{tt.field}, tt.also...) {
				f := newCatalogFake(t, policy.ReadWriteDelete, nil, nil)
				a := args{"body": args{"imageName": "alpine", field: secret}}
				maps.Copy(a, tt.args)
				msg := refused(t, f, tt.tool, a)
				if !strings.Contains(msg, "is not allowed") || strings.Contains(msg, secret) {
					t.Errorf("%s: message = %q", field, msg)
				}
			}
		})
	}
}

func TestUpdateProjectRejectsEmptyOverride(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		body    args
		refused bool
	}{
		{"empty", args{"overrideContent": ""}, true},
		{"blank", args{"overrideContent": " \n\t"}, true},
		{"other case", args{"OverrideContent": ""}, true},
		{"second spelling", args{"overrideContent": "services: {}", "OverrideContent": ""}, true},
		{"content", args{"overrideContent": "services: {}"}, false},
		{"absent", args{"name": "n"}, false},
		{"null", args{"overrideContent": nil}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newCatalogFake(t, policy.ReadWrite, nil, nil)
			a := args{"id": "0", "projectId": "p1", "body": tt.body}
			if tt.refused {
				if msg := refused(t, f, "update_project", a); msg != `body field "overrideContent" must not be empty` {
					t.Errorf("message = %q", msg)
				}
				return
			}
			if _, err := f.call(t, "update_project", a); err != nil || len(f.requests()) != 1 {
				t.Errorf("err = %v, %d requests, want 1", err, len(f.requests()))
			}
		})
	}
}

func TestClientRefusesByModeAndClass(t *testing.T) {
	t.Parallel()

	container := args{"id": "0", "containerId": "c1"}
	project := args{"id": "0", "projectId": "p1"}
	writes := map[string]args{
		"start_container": container,
		"update_project":  {"id": "0", "projectId": "p1", "body": args{}},
		"create_project":  {"id": "0", "name": "n", "composeContent": "x"},
	}
	deletes := map[string]args{
		"delete_container":          container,
		"delete_project_deployment": project,
	}
	for _, tt := range []struct {
		mode          policy.Mode
		write, delete string // expected refusal, "" if allowed
	}{
		{policy.ReadOnly, "read-only mode", "read-only mode"},
		{policy.ReadWrite, "", "the mode does not allow this operation"},
		{policy.ReadWriteDelete, "", ""},
	} {
		t.Run(string(tt.mode), func(t *testing.T) {
			t.Parallel()
			check := func(name string, a args, want string) {
				t.Helper()
				f := newCatalogFake(t, tt.mode, nil, nil)
				if want == "" {
					if _, err := f.call(t, name, a); err != nil || len(f.requests()) != 1 {
						t.Errorf("%s: err = %v, %d requests", name, err, len(f.requests()))
					}
					return
				}
				if msg := refused(t, f, name, a); msg != want {
					t.Errorf("%s: message = %q, want %q", name, msg, want)
				}
			}
			for name, a := range writes {
				check(name, a, tt.write)
			}
			for name, a := range deletes {
				check(name, a, tt.delete)
			}
			// A tool table that calls a delete tool a writing one does not
			// get it through.
			f := newCatalogFake(t, tt.mode, nil, nil)
			for _, name := range []string{"delete_container", "delete_project_deployment"} {
				tool, _ := f.tbl.Lookup(name)
				tool.Class = policy.ClassWrite
				a := deletes[name]
				_, err := f.client.Call(t.Context(), tool, a)
				if (err == nil) != (tt.delete == "") {
					t.Errorf("%s as W: err = %v", name, err)
				}
			}
			// Without a catalog tool nothing but GET leaves the client.
			f = newCatalogFake(t, tt.mode, nil, nil)
			for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
				if _, err := f.client.Do(t.Context(), method, "/x", nil, nil); err == nil {
					t.Errorf("Do %s went through", method)
				}
			}
			if n := len(f.requests()); n != 0 {
				t.Errorf("%d requests reached Arcane", n)
			}
		})
	}
}

func stream(lines ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", jsonStream)
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}
}

func decode(t *testing.T, text string) streamResult {
	t.Helper()
	var res streamResult
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		t.Fatalf("not JSON: %v: %q", err, text)
	}
	return res
}

func TestStreamTools(t *testing.T) {
	t.Parallel()

	const activity = `{"type":"activity","activityId":"a-1"}`
	pull := args{"id": "0", "body": args{"imageName": "alpine"}}
	run := func(t *testing.T, h http.HandlerFunc, mod func(*Options)) (string, error) {
		t.Helper()
		return newCatalogFake(t, policy.ReadWrite, h, mod).call(t, "pull_image", pull)
	}

	// One line above the limit, in an answer that may be larger than it.
	giant := `{"status":"` + strings.Repeat("x", maxStreamLine) + `"}`
	const dropped = "a line longer than 1 MiB was dropped from the output; it may have contained an error"
	wide := func(o *Options) { o.MaxTextBytes = 4 << 20 }

	t.Run("done", func(t *testing.T) {
		t.Parallel()
		out, err := run(t, stream(activity, `{"status":"Downloading"}`, `{"done":true}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res := decode(t, out); res.Status != "done" || res.ActivityID != "a-1" || !strings.Contains(res.OutputTail, "Downloading") {
			t.Errorf("result = %+v", res)
		}
	})
	t.Run("error-line", func(t *testing.T) {
		t.Parallel()
		out, err := run(t, stream(activity, `{"error":"boom"}`, `{"done":true}`), nil)
		ce, ok := errors.AsType[*CallError](err)
		if !ok || out != "" {
			t.Fatalf("out = %q, err = %v, want a tool error", out, err)
		}
		if res := decode(t, ce.Msg); res.Status != "error" || res.Error != "boom" || res.ActivityID != "a-1" {
			t.Errorf("result = %+v", res)
		}
	})
	t.Run("ends-early", func(t *testing.T) {
		t.Parallel()
		_, err := run(t, stream(activity), nil)
		if err == nil || !strings.Contains(err.Error(), "ended before") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("timeout-keeps-running", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		// Deferred, not a cleanup: it must run before the fake server
		// closes, which waits for the handler.
		defer close(release)
		out, err := run(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", jsonStream)
			fmt.Fprintln(w, activity)
			fmt.Fprint(w, `{"token":"half-secret`)
			_ = http.NewResponseController(w).Flush()
			<-release
		}, func(o *Options) { o.WriteTimeout = 300 * time.Millisecond })
		if err != nil {
			t.Fatal(err)
		}
		res := decode(t, out)
		if res.Status != "running" || res.ActivityID != "a-1" || res.Error != "" || !strings.Contains(res.Note, "get_activity") {
			t.Errorf("result = %+v", res)
		}
		if strings.Contains(out, "half-secret") {
			t.Errorf("a cut line is in the answer: %s", out)
		}
	})
	t.Run("timeout-before-headers", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		// Deferred, not a cleanup: it must run before the fake server
		// closes, which waits for the handler.
		defer close(release)
		out, err := run(t, func(http.ResponseWriter, *http.Request) { <-release },
			func(o *Options) { o.WriteTimeout = 300 * time.Millisecond })
		if err != nil || decode(t, out).Status != "running" {
			t.Errorf("out = %q, err = %v", out, err)
		}
	})
	t.Run("redacts-output", func(t *testing.T) {
		t.Parallel()
		out, err := run(t, stream(`{"status":"PASSWORD=hunter2"}`, "plain TOKEN=hunter2", `{"done":true}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "hunter2") || !strings.Contains(out, "PASSWORD=***") {
			t.Errorf("out = %s", out)
		}
	})
	t.Run("tail-limit", func(t *testing.T) {
		t.Parallel()
		lines := make([]string, 0, 300)
		for i := range 299 {
			lines = append(lines, fmt.Sprintf(`{"n":"line-%03d"}`, i))
		}
		lines = append(lines, `{"done":true}`)
		out, err := run(t, stream(lines...), func(o *Options) { o.MaxTextBytes = 200 })
		if err != nil {
			t.Fatal(err)
		}
		res := decode(t, out)
		if len(res.OutputTail) > 200 || !strings.Contains(res.OutputTail, "line-298") || strings.Contains(res.OutputTail, "line-000") {
			t.Errorf("tail (%d bytes) = %q", len(res.OutputTail), res.OutputTail)
		}
	})
	t.Run("line-too-long", func(t *testing.T) {
		t.Parallel()
		out, err := run(t, stream(activity, giant, `{"done":true}`), wide)
		if err != nil {
			t.Fatal(err)
		}
		res := decode(t, out)
		if res.Status != "done" || !strings.Contains(res.OutputTail, "[line too long]") {
			t.Errorf("status = %q, tail of %d bytes", res.Status, len(res.OutputTail))
		}
		if strings.Contains(out, "xxxx") {
			t.Error("the long line is in the answer")
		}
		if res.Note != dropped {
			t.Errorf("note = %q, want %q", res.Note, dropped)
		}
	})
	t.Run("line-too-long-timeout", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		defer close(release) // before the fake server closes
		out, err := run(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", jsonStream)
			fmt.Fprintln(w, giant)
			_ = http.NewResponseController(w).Flush()
			<-release
		}, func(o *Options) { wide(o); o.WriteTimeout = time.Second })
		if err != nil {
			t.Fatal(err)
		}
		if res := decode(t, out); res.Status != "running" || res.Note != runningNote+"; "+dropped {
			t.Errorf("status = %q, note = %q", res.Status, res.Note)
		}
	})
	t.Run("line-too-long-error", func(t *testing.T) {
		t.Parallel()
		// Two such lines give one note.
		_, err := run(t, stream(giant, giant, `{"error":"boom"}`), wide)
		ce, ok := errors.AsType[*CallError](err)
		if !ok {
			t.Fatalf("err = %v, want a tool error", err)
		}
		if res := decode(t, ce.Msg); res.Status != "error" || res.Error != "boom" || res.Note != dropped {
			t.Errorf("status = %q, error = %q, note = %q", res.Status, res.Error, res.Note)
		}
	})
	t.Run("marker-from-arcane", func(t *testing.T) {
		t.Parallel()
		out, err := run(t, stream("[line too long]", `{"done":true}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res := decode(t, out); res.Note != "" {
			t.Errorf("note = %q, want none", res.Note)
		}
	})
	t.Run("no-binary-error", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"pull_image", "deploy_project", "redeploy_project", "pull_project_images"} {
			f := newCatalogFake(t, policy.ReadWrite, stream(`{"done":true}`), nil)
			a := pull
			if name != "pull_image" {
				a = args{"id": "0", "projectId": "p1"}
			}
			if out, err := f.call(t, name, a); err != nil || decode(t, out).Status != "done" {
				t.Errorf("%s: out = %q, err = %v", name, out, err)
			}
		}
	})
}

// A catalog tool has the write timeout, not the limit of the read tools.
func TestWriteToolUsesWriteTimeout(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	defer close(release) // before the fake server closes
	f := newCatalogFake(t, policy.ReadWrite, func(http.ResponseWriter, *http.Request) { <-release },
		func(o *Options) { o.CallTimeout, o.WriteTimeout = 5*time.Second, 300*time.Millisecond })
	start := time.Now()
	_, err := f.call(t, "restart_container", args{"id": "0", "containerId": "c1"})
	if took := time.Since(start); err == nil || took >= 2*time.Second {
		t.Errorf("restart_container: err = %v after %s, want a timeout after 300ms", err, took)
	}
}

// Only a writing call that Arcane received and that runs out of time gets the
// warning that the operation may go on.
func TestWriteTimeoutHint(t *testing.T) {
	t.Parallel()

	const (
		plain  = "Arcane unreachable: timeout"
		hinted = plain + "; the operation may still be running in Arcane; check its state before retrying"
	)
	container := args{"id": "0", "containerId": "c1"}
	short := func(o *Options) { o.CallTimeout, o.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond }
	// begun sends the headers and the start of a body, nothing if both are
	// empty, and then hangs.
	hang := func(release <-chan struct{}, contentType, begun string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
				fmt.Fprint(w, begun)
				_ = http.NewResponseController(w).Flush()
			}
			<-release
		}
	}

	for _, tt := range []struct {
		name, tool, contentType, begun, want string
	}{
		{"write without headers", "restart_container", "", "", hinted},
		{"write in a JSON body", "restart_container", "application/json", `{"a":`, hinted},
		{"write in a text body", "restart_container", "text/plain", "begun", hinted},
		{"delete without headers", "delete_container", "", "", hinted},
		{"read without headers", "get_container", "", "", plain},
		{"read in a JSON body", "get_container", "application/json", `{"a":`, plain},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			defer close(release) // before the fake server closes
			f := newCatalogFake(t, policy.ReadWriteDelete, hang(release, tt.contentType, tt.begun), short)
			if _, err := f.call(t, tt.tool, container); err == nil || err.Error() != tt.want {
				t.Errorf("%s: err = %v, want %q", tt.tool, err, tt.want)
			}
		})
	}
	t.Run("stream without headers", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		defer close(release)
		f := newCatalogFake(t, policy.ReadWrite, hang(release, "", ""), short)
		out, err := f.call(t, "pull_image", args{"id": "0", "body": args{"imageName": "alpine"}})
		if err != nil {
			t.Fatal(err)
		}
		if res := decode(t, out); res.Status != "running" || res.Note != runningNote {
			t.Errorf("result = %+v", res)
		}
	})
	t.Run("busy", func(t *testing.T) {
		t.Parallel()
		f := newCatalogFake(t, policy.ReadWrite, nil, func(o *Options) { short(o); o.MaxInflight = 1 })
		f.client.sem <- struct{}{} // the only slot is taken
		if msg := refused(t, f, "restart_container", container); msg != "Arcane busy: timeout" {
			t.Errorf("message = %q", msg)
		}
	})
	t.Run("canceled by the caller", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		defer close(release)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		f := newCatalogFake(t, policy.ReadWrite, func(http.ResponseWriter, *http.Request) {
			cancel()
			<-release
		}, nil)
		tool, _ := f.tbl.Lookup("restart_container")
		if _, err := f.client.Call(ctx, tool, container); err == nil || err.Error() != "Arcane unreachable: call canceled" {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("connection failed", func(t *testing.T) {
		t.Parallel()
		f := newCatalogFake(t, policy.ReadWrite, nil, func(o *Options) { o.BaseURL = "http://127.0.0.1:1" })
		if msg := refused(t, f, "restart_container", container); msg != "Arcane unreachable: connection failed" {
			t.Errorf("message = %q", msg)
		}
	})
}

func TestCreateProjectMultipart(t *testing.T) {
	t.Parallel()

	f := newCatalogFake(t, policy.ReadWrite, nil, nil)
	if _, err := f.call(t, "create_project", args{
		"id": "0", "name": "web", "composeContent": "services: {}", "envContent": "A=1", "tags": []any{"t1"},
	}); err != nil {
		t.Fatal(err)
	}
	r := f.requests()[0]
	if !strings.HasPrefix(r.contentType, "multipart/form-data; boundary=") || r.key != testKey {
		t.Fatalf("content type = %q, key ok = %v", r.contentType, r.key == testKey)
	}
	_, params, err := mime.ParseMediaType(r.contentType)
	if err != nil {
		t.Fatal(err)
	}
	form, err := multipart.NewReader(strings.NewReader(r.body), params["boundary"]).ReadForm(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(form.File) != 0 || len(form.Value) != 2 {
		t.Fatalf("files %v, values %v", form.File, form.Value)
	}
	var project map[string]any
	if err := json.Unmarshal([]byte(form.Value["project"][0]), &project); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"name": "web", "composeContent": "services: {}", "envContent": "A=1", "tags": []any{"t1"}}
	if diff := cmp.Diff(want, project); diff != "" {
		t.Errorf("project (-want +got):\n%s", diff)
	}
	if got := form.Value["manifest"][0]; got != `{"fileChanges":[]}` {
		t.Errorf("manifest = %s", got)
	}

	for name, a := range map[string]args{
		"no name":       {"id": "0", "composeContent": "x"},
		"name not text": {"id": "0", "name": 1, "composeContent": "x"},
		"env not text":  {"id": "0", "name": "n", "composeContent": "x", "envContent": true},
		"tags not list": {"id": "0", "name": "n", "composeContent": "x", "tags": "a"},
		"body":          {"id": "0", "name": "n", "composeContent": "x", "body": args{}},
		"too large":     {"id": "0", "name": "n", "composeContent": strings.Repeat("x", MaxBodyBytes)},
	} {
		f := newCatalogFake(t, policy.ReadWrite, nil, nil)
		if msg := refused(t, f, "create_project", a); strings.Contains(msg, "xxxx") {
			t.Errorf("%s: message repeats the input", name)
		}
	}
}
