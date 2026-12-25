package server

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/tools"
	"github.com/WackEarl/arcane-mcp/internal/upstream"
)

// startCatalog serves every tool of the real spec in read-write-delete mode
// against h.
func startCatalog(t *testing.T, h http.HandlerFunc) (*env, *tools.Table) {
	t.Helper()
	arcane := httptest.NewServer(h)
	t.Cleanup(arcane.Close)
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
	client, err := upstream.New(upstream.Options{
		BaseURL: arcane.URL, Prefix: upstream.Prefix(doc.BasePath), APIKey: canaryKey, Mode: policy.ReadWriteDelete,
		CallTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxJSONBytes: 64 << 10, MaxTextBytes: 64 << 10,
		MaxInflight: 4, Version: "test", Redactor: redact.New([]string{canaryKey, canaryToken}, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{logs: &syncBuffer{}, arcane: arcane}
	srv, err := New(Options{
		Table: tbl, Caller: client, Tokens: []string{canaryToken}, Mode: policy.ReadWriteDelete, Version: "test",
		CallTimeout: 5 * time.Second, Logger: slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(srv.Handler())
	t.Cleanup(front.Close)
	e.url = front.URL
	return e, tbl
}

// sampleArgs fills the required arguments of a tool and sends a canary in
// the body, as a caller's own secret.
func sampleArgs(tool tools.Tool) map[string]any {
	if tool.Multipart {
		return map[string]any{"id": "0", "name": "n", "composeContent": "password=canary-input"}
	}
	out := map[string]any{}
	for _, p := range tool.Op.Parameters {
		if p.Required && (tool.Action == "" || p.Name != "action") {
			out[p.Name] = "x1"
		}
		if p.Required && p.Name == "action" && tool.Action == "" {
			out[p.Name] = "all"
		}
	}
	if tool.Op.Body != nil && !tool.NoBody {
		out["body"] = map[string]any{"imageName": "canary-input"}
	}
	return out
}

func TestWriteToolResponsesRedacted(t *testing.T) {
	t.Parallel()

	leak := `{"note":"password=canary-1","token":"canary-2","auth":"Bearer canary-3","envContent":"X=canary-4","k":"` + canaryKey + `"}`
	for _, failing := range []bool{false, true} {
		e, tbl := startCatalog(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			switch {
			case failing:
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, `{"error":"password=canary-1 token=canary-2 Bearer canary-3 %s"}`, canaryKey)
			case strings.HasPrefix(r.Header.Get("Accept"), "application/x-json-stream"):
				w.Header().Set("Content-Type", "application/x-json-stream")
				fmt.Fprintf(w, "%s\n{\"done\":true}\n", leak)
			default:
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, leak)
			}
		})
		s := e.connect(t, canaryToken)
		checked := 0
		for _, tool := range tbl.All() {
			if tool.Class == policy.ClassRead {
				continue
			}
			checked++
			out, isErr := call(t, s, tool.Name, sampleArgs(tool))
			if isErr != failing {
				t.Errorf("%s: isError = %v: %s", tool.Name, isErr, out)
			}
			if !strings.Contains(out, "***") || strings.Contains(out, "canary-") {
				t.Errorf("%s: answer = %s", tool.Name, out)
			}
		}
		if checked != 27 {
			t.Errorf("%d tools checked, want 27", checked)
		}
		if logs := e.logs.String(); strings.Contains(logs, "canary-") || !strings.Contains(logs, `"tool":"create_project"`) {
			t.Errorf("log = %s", logs)
		}
	}
}

func TestToolAnnotations(t *testing.T) {
	t.Parallel()

	e, tbl := startCatalog(t, jsonOK(`{}`))
	list, err := e.connect(t, canaryToken).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != 96 {
		t.Fatalf("%d tools listed", len(list.Tools))
	}
	for _, listed := range list.Tools {
		tool, _ := tbl.Lookup(listed.Name)
		a := listed.Annotations
		wantRead := tool.Class == policy.ClassRead
		wantDestructive := strings.HasPrefix(listed.Name, "delete_")
		if a == nil || a.ReadOnlyHint != wantRead || a.DestructiveHint == nil || *a.DestructiveHint != wantDestructive {
			t.Errorf("%s: annotations = %+v", listed.Name, a)
		}
	}
}
