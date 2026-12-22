package openapi

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const miniSpec = `{
 "openapi": "3.1.0",
 "info": {"title": "t", "version": "9.9.9"},
 "servers": [{"url": "http://x.example/api/"}],
 "paths": {
  "/containers/{id}": {
   "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
   "get": {
    "operationId": "GetContainer", "summary": "One", "tags": ["Containers"],
    "parameters": [
     {"name": "limit", "in": "query", "schema": {"type": ["integer", "null"]}},
     {"name": "X-Trace", "in": "header", "schema": {"type": "string"}},
     {"$ref": "#/components/parameters/Start"}
    ],
    "responses": {"200": {"description": "ok", "content": {"application/json; charset=utf-8": {}}}, "default": {"$ref": "#/components/responses/Err"}}
   },
   "post": {
    "operationId": "Create",
    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Node"}}}},
    "responses": {"200": {"description": "ok", "content": {"text/event-stream": {}}}}
   },
   "delete": {
    "requestBody": {"content": {"multipart/form-data": {}}},
    "responses": {}
   }
  }
 },
 "components": {
  "parameters": {"Start": {"name": "start", "in": "query", "schema": {"type": "integer", "example": 3}}},
  "responses": {"Err": {"description": "e", "content": {"application/problem+json": {}}}},
  "schemas": {
   "Node": {"type": "object", "properties": {"next": {"$ref": "#/components/schemas/Node"}, "name": {"type": "string", "example": "a"}}}
  }
 }
}`

func TestParse(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(miniSpec))
	if err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI != "3.1.0" || doc.Version != "9.9.9" || doc.BasePath != "/api" {
		t.Errorf("header = %q %q %q", doc.OpenAPI, doc.Version, doc.BasePath)
	}
	got := make([]string, 0, len(doc.Operations))
	for _, op := range doc.Operations {
		got = append(got, op.Method+" "+op.Path)
	}
	want := []string{"GET /containers/{id}", "POST /containers/{id}", "DELETE /containers/{id}"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("operations (-want +got):\n%s", diff)
	}

	get := doc.Operations[0]
	if get.ID != "GetContainer" || get.Summary != "One" {
		t.Errorf("get = %+v", get)
	}
	params := make([]string, 0, len(get.Parameters))
	for _, p := range get.Parameters {
		params = append(params, p.In+":"+p.Name)
	}
	// The header parameter is dropped; the path-level one comes first.
	if diff := cmp.Diff([]string{"path:id", "query:limit", "query:start"}, params); diff != "" {
		t.Errorf("parameters (-want +got):\n%s", diff)
	}
	if !get.Parameters[0].Required || get.Parameters[1].Required {
		t.Errorf("required flags wrong: %+v", get.Parameters)
	}
	if diff := cmp.Diff(map[string]any{"type": "integer"}, get.Parameters[2].Schema); diff != "" {
		t.Errorf("example must be dropped (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"application/json", "application/problem+json"}, get.ResponseTypes); diff != "" {
		t.Errorf("response types (-want +got):\n%s", diff)
	}

	post := doc.Operations[1]
	if post.Body == nil || !post.Body.Required || post.OtherBody {
		t.Fatalf("post body = %+v other=%v", post.Body, post.OtherBody)
	}
	// The recursive property resolves to {} at the cycle.
	props := post.Body.Schema["properties"].(map[string]any)
	if next := props["next"].(map[string]any); len(next) != 0 {
		t.Errorf("cycle did not end in {}: %v", next)
	}
	if diff := cmp.Diff([]string{"text/event-stream"}, post.ResponseTypes); diff != "" {
		t.Errorf("post response types (-want +got):\n%s", diff)
	}

	del := doc.Operations[2]
	if del.Body != nil || !del.OtherBody {
		t.Errorf("delete body = %+v other=%v", del.Body, del.OtherBody)
	}
}

func TestLoadGzip(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(miniSpec)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	doc, err := Load(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Operations) != 3 {
		t.Errorf("operations = %d, want 3", len(doc.Operations))
	}
}

func TestParseInvalid(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"not json":      `nope`,
		"swagger 2":     `{"openapi":"2.0","paths":{}}`,
		"no version":    `{"paths":{}}`,
		"no paths":      `{"openapi":"3.1.0"}`,
		"paths a list":  `{"openapi":"3.1.0","paths":[]}`,
		"empty content": ``,
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse([]byte(in)); !errors.Is(err, ErrInvalid) {
				t.Errorf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestParseTolerant(t *testing.T) {
	t.Parallel()

	// Malformed members are skipped, never a panic.
	in := `{"openapi":"3.0.3","paths":{"/a":5,"/b":{"get":{"tags":[1,"T"],"parameters":[7,{"name":1},{"$ref":"#/nope"}],"requestBody":3,"responses":4},"post":"x"}}}`
	doc, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Operations) != 1 || len(doc.Operations[0].Tags) != 1 || len(doc.Operations[0].Parameters) != 0 {
		t.Errorf("operations = %+v", doc.Operations)
	}
}

func TestResolveRefLimits(t *testing.T) {
	t.Parallel()

	root := map[string]any{"c": map[string]any{
		"A":   map[string]any{"$ref": "#/c/B"},
		"B":   map[string]any{"$ref": "#/c/A"},
		"S":   map[string]any{"type": "string"},
		"a/b": map[string]any{"type": "integer"},
	}}
	tests := []struct {
		name string
		ref  string
		want any
	}{
		{"plain", "#/c/S", map[string]any{"type": "string"}},
		{"escaped slash", "#/c/a~1b", map[string]any{"type": "integer"}},
		{"cycle", "#/c/A", map[string]any{}},
		{"missing", "#/c/Z", map[string]any{}},
		{"external", "http://x/y#/c/S", map[string]any{}},
		{"no slash", "#c", map[string]any{}},
	}
	r := NewResolver(root)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tt.want, r.Resolve(map[string]any{"$ref": tt.ref})); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

func TestResolveDepthLimit(t *testing.T) {
	t.Parallel()

	// A chain of 20 references ends in {} once MaxRefDepth is exceeded.
	schemas := map[string]any{}
	for i := range 20 {
		next := map[string]any{"$ref": "#/s/n" + string(rune('a'+i+1))}
		schemas["n"+string(rune('a'+i))] = map[string]any{"type": "object", "properties": map[string]any{"p": next}}
	}
	r := NewResolver(map[string]any{"s": schemas})
	out := r.Resolve(map[string]any{"$ref": "#/s/na"})

	depth := 0
	for cur := out.(map[string]any); len(cur) > 0; depth++ {
		cur = cur["properties"].(map[string]any)["p"].(map[string]any)
	}
	if depth != MaxRefDepth {
		t.Errorf("depth = %d, want %d", depth, MaxRefDepth)
	}
}

func TestResolveDoesNotModifyInput(t *testing.T) {
	t.Parallel()

	in := map[string]any{"type": "string", "example": "x"}
	_ = NewResolver(map[string]any{}).Resolve(in)
	if _, ok := in["example"]; !ok {
		t.Error("input was modified")
	}
}

func FuzzResolveRef(f *testing.F) {
	f.Add("#/a/b")
	f.Add("#/a/~0~1")
	f.Add("#")
	f.Add("#/%zz")
	f.Add("")
	root := map[string]any{"a": map[string]any{
		"b": map[string]any{"$ref": "#/a/c"},
		"c": map[string]any{"items": map[string]any{"$ref": "#/a/b"}},
	}}
	r := NewResolver(root)
	f.Fuzz(func(t *testing.T, ref string) {
		out := r.Resolve(map[string]any{"$ref": ref})
		if _, err := json.Marshal(out); err != nil {
			t.Fatalf("result for %q is not JSON: %v", ref, err)
		}
	})
}

func TestFixtureIsArcane342(t *testing.T) {
	const path = "../../testdata/openapi-v3.4.2.json.gz"
	if _, err := os.Stat(path); err != nil {
		t.Skip("fixture not committed yet")
	}
	doc, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Version != "3.4.2" {
		t.Errorf("info.version = %q, want 3.4.2", doc.Version)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Errorf("openapi = %q, want 3.1.*", doc.OpenAPI)
	}
	if len(doc.Operations) == 0 {
		t.Error("no operations")
	}
}
