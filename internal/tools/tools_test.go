package tools

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const fixturePath = "../../testdata/openapi-v3.4.2.json.gz"

func mini(t *testing.T) *openapi.Document {
	t.Helper()
	const spec = `{"openapi":"3.1.0","info":{"version":"3.4.2"},"paths":{
 "/environments/{id}/containers":{"get":{"operationId":"ListContainers","summary":"List","tags":["Containers"],
  "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}},{"name":"limit","in":"query","schema":{"type":"integer"}}]}},
 "/environments/{id}/containers/{cid}":{"delete":{"operationId":"container-delete","tags":["Containers"],
  "parameters":[{"name":"id","in":"path","schema":{}},{"name":"cid","in":"path","schema":{}}]},
  "put":{"operationId":"UpdateContainer","tags":["Containers"],"parameters":[{"name":"id","in":"path","schema":{}},{"name":"cid","in":"path","schema":{}}],
   "requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","properties":{"a":{"type":"string"}}}}}}}},
 "/health":{"get":{"tags":["Health"]}},
 "/users":{"get":{"operationId":"ListUsers","tags":["Users"]}},
 "/events":{"get":{"operationId":"EventStream","tags":["Events"],"responses":{"200":{"description":"x","content":{"text/event-stream":{}}}}}}
}}`
	doc, err := openapi.Parse([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func build(t *testing.T, doc *openapi.Document, mode policy.Mode, f policy.File) *Table {
	t.Helper()
	p, err := policy.New(mode, f)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := Build(doc, p)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

func TestToolNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id, method, path, want string
	}{
		{"ListContainers", "GET", "/x", "list_containers"},
		{"container-logs-download", "GET", "/x", "container_logs_download"},
		{"GetOIDCConfig", "GET", "/x", "get_oidc_config"},
		{"listV2Items", "GET", "/x", "list_v2_items"},
		{"", "GET", "/environments/{id}/containers", "get_environments_id_containers"},
		{"", "POST", "/a-b/c", "post_a_b_c"},
		{"  weird..name ", "GET", "/x", "weird_name"},
	}
	for _, tt := range tests {
		if got := Name(openapi.Operation{ID: tt.id, Method: tt.method, Path: tt.path}); got != tt.want {
			t.Errorf("Name(%q, %s %s) = %q, want %q", tt.id, tt.method, tt.path, got, tt.want)
		}
	}
}

func TestToolNamesLong(t *testing.T) {
	t.Parallel()

	longID := strings.Repeat("VeryLongOperation", 8)
	other := longID + "X"
	a := Name(openapi.Operation{ID: longID, Method: "GET"})
	b := Name(openapi.Operation{ID: other, Method: "GET"})
	if len(a) > MaxNameLen || len(b) > MaxNameLen {
		t.Errorf("names too long: %d, %d", len(a), len(b))
	}
	if a == b {
		t.Error("different operation ids shortened to the same name")
	}
	if a != Name(openapi.Operation{ID: longID, Method: "GET"}) {
		t.Error("shortened name is not stable")
	}
}

func TestToolNamesStable(t *testing.T) {
	t.Parallel()

	doc := mini(t)
	first := Golden(build(t, doc, policy.ReadWrite, policy.File{}))
	second := Golden(build(t, doc, policy.ReadWrite, policy.File{}))
	if first != second {
		t.Errorf("two builds differ:\n%s\n%s", first, second)
	}
}

func TestBuildPolicy(t *testing.T) {
	t.Parallel()

	doc := mini(t)
	ro := Golden(build(t, doc, policy.ReadOnly, policy.File{}))
	wantRO := "get_health\tGET\t/health\tHealth\nlist_containers\tGET\t/environments/{id}/containers\tContainers\n"
	if diff := cmp.Diff(wantRO, ro); diff != "" {
		t.Errorf("read-only (-want +got):\n%s", diff)
	}
	rw := Golden(build(t, doc, policy.ReadWrite, policy.File{}))
	for _, name := range []string{"container_delete", "update_container"} {
		if !strings.Contains(rw, name+"\t") {
			t.Errorf("read-write lacks %s:\n%s", name, rw)
		}
	}
	for _, hidden := range []string{"list_users", "event_stream"} {
		if strings.Contains(rw, hidden) {
			t.Errorf("%s is exposed:\n%s", hidden, rw)
		}
	}
}

func TestSchemaAndAnnotations(t *testing.T) {
	t.Parallel()

	tbl := build(t, mini(t), policy.ReadWrite, policy.File{})

	list, ok := tbl.Lookup("list_containers")
	if !ok {
		t.Fatal("list_containers missing")
	}
	want := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":    map[string]any{"type": "string"},
			"limit": map[string]any{"type": "integer"},
		},
		"additionalProperties": false,
		"required":             []string{"id"},
	}
	if diff := cmp.Diff(want, list.InputSchema); diff != "" {
		t.Errorf("schema (-want +got):\n%s", diff)
	}
	if !list.ReadOnly || list.Destructive || list.Idempotent {
		t.Errorf("GET annotations = %+v", list)
	}
	if !strings.HasSuffix(list.Description, "Arcane GET /environments/{id}/containers (tag: Containers)") {
		t.Errorf("description = %q", list.Description)
	}

	del, _ := tbl.Lookup("container_delete")
	if !del.Destructive || !del.Idempotent || del.ReadOnly {
		t.Errorf("DELETE annotations = %+v", del)
	}
	put, _ := tbl.Lookup("update_container")
	if put.Destructive || !put.Idempotent {
		t.Errorf("PUT annotations = %+v", put)
	}
	props := put.InputSchema["properties"].(map[string]any)
	if _, ok := props["body"]; !ok {
		t.Error("PUT schema has no body property")
	}
	if diff := cmp.Diff([]string{"body", "cid", "id"}, put.InputSchema["required"]); diff != "" {
		t.Errorf("required (-want +got):\n%s", diff)
	}

	for _, tool := range tbl.All() {
		checkSchema(t, tool)
	}
}

// checkSchema verifies the shape every input schema must have.
func checkSchema(t *testing.T, tool Tool) {
	t.Helper()
	if len(tool.Name) > MaxNameLen || tool.Name == "" {
		t.Errorf("tool name %q has a bad length", tool.Name)
	}
	s := tool.InputSchema
	if s["type"] != "object" || s["additionalProperties"] != false {
		t.Errorf("%s: schema is not a closed object: %v", tool.Name, s)
	}
	if _, err := json.Marshal(s); err != nil {
		t.Errorf("%s: schema is not JSON: %v", tool.Name, err)
	}
	props, _ := s["properties"].(map[string]any)
	if req, ok := s["required"].([]string); ok {
		for _, name := range req {
			if _, ok := props[name]; !ok {
				t.Errorf("%s: required %q has no property", tool.Name, name)
			}
		}
	}
	if len(tool.Description) == 0 || !strings.Contains(tool.Description, "Arcane "+tool.Op.Method+" ") {
		t.Errorf("%s: description %q lacks the Arcane line", tool.Name, tool.Description)
	}
}

func TestSchemaCycleIsEmpty(t *testing.T) {
	t.Parallel()

	doc, err := openapi.Parse([]byte(`{"openapi":"3.1.0","paths":{"/a":{"post":{"operationId":"A","tags":["Containers"],
 "requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/N"}}}}}}},
 "components":{"schemas":{"N":{"type":"object","properties":{"n":{"$ref":"#/components/schemas/N"}}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	tbl := build(t, doc, policy.ReadWrite, policy.File{})
	tool, _ := tbl.Lookup("a")
	body := tool.InputSchema["properties"].(map[string]any)["body"].(map[string]any)
	if n := body["properties"].(map[string]any)["n"].(map[string]any); len(n) != 0 {
		t.Errorf("cycle = %v, want {}", n)
	}
}

func TestBuildFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		spec string
		want error
	}{
		{"collision", `{"openapi":"3.1.0","paths":{"/a":{"get":{"operationId":"ListA","tags":["Containers"]}},"/b":{"get":{"operationId":"list-a","tags":["Containers"]}}}}`, ErrCollision},
		{"same name in path and query", `{"openapi":"3.1.0","paths":{"/a/{x}":{"get":{"operationId":"A","tags":["Containers"],"parameters":[{"name":"x","in":"path"},{"name":"x","in":"query"}]}}}}`, ErrParameter},
		{"parameter named body", `{"openapi":"3.1.0","paths":{"/a":{"get":{"operationId":"A","tags":["Containers"],"parameters":[{"name":"body","in":"query"}]}}}}`, ErrParameter},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc, err := openapi.Parse([]byte(tt.spec))
			if err != nil {
				t.Fatal(err)
			}
			p, err := policy.Default(policy.ReadOnly)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Build(doc, p); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestDescriptionTruncated(t *testing.T) {
	t.Parallel()

	desc := description(openapi.Operation{Summary: "S", Description: strings.Repeat("ä", 2000), Method: "GET", Path: "/p", Tags: []string{"T"}})
	body, line, _ := strings.Cut(desc, "\nArcane")
	if len(body) > MaxDescriptionBytes+1 || !strings.HasSuffix(desc, "GET /p (tag: T)") || line == "" {
		t.Errorf("description = %d bytes, %q", len(desc), desc[len(desc)-30:])
	}
}

// loadFixture returns the Arcane v3.4.2 spec or skips until it is committed.
func loadFixture(t *testing.T) *openapi.Document {
	t.Helper()
	if _, err := os.Stat(fixturePath); err != nil {
		t.Skip("fixture not committed yet")
	}
	doc, err := openapi.LoadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestFixtureNamesAndSchemas(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	seen := map[string]string{}
	for _, op := range doc.Operations {
		name := Name(op)
		if prev, dup := seen[name]; dup {
			t.Errorf("name %q is %s and %s %s", name, prev, op.Method, op.Path)
		}
		seen[name] = op.Method + " " + op.Path
	}
	tbl := build(t, doc, policy.ReadWrite, policy.File{})
	if tbl.Len() == 0 {
		t.Fatal("no tools")
	}
	for _, tool := range tbl.All() {
		checkSchema(t, tool)
	}
}

func TestGolden(t *testing.T) {
	doc := loadFixture(t)
	for _, tt := range []struct {
		file string
		mode policy.Mode
	}{
		{"tools-readonly.golden", policy.ReadOnly},
		{"tools-readwrite.golden", policy.ReadWrite},
	} {
		got := Golden(build(t, doc, tt.mode, policy.File{}))
		path := filepath.Join("..", "..", "testdata", tt.file)
		if *update {
			if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(string(want), got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tt.file, diff)
		}
	}
}

func TestDefaultAllowEntriesMatchSomething(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	for _, tag := range policy.DefaultAllowTags() {
		found := false
		for _, op := range doc.Operations {
			for _, ot := range op.Tags {
				found = found || strings.EqualFold(ot, tag)
			}
		}
		if !found {
			t.Errorf("default allow tag %q matches no operation of the fixture", tag)
		}
	}
}

func TestDefaultDenyFixture(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	badTags := []string{"Users", "Roles", "API Keys", "Settings", "System Backups", "Variables", "Container Registries", "Webhooks"}
	badSegments := policy.HardExcludedSegments()
	badSegments = append(badSegments, "secrets", "files")
	for _, mode := range []policy.Mode{policy.ReadOnly, policy.ReadWrite} {
		tbl := build(t, doc, mode, policy.File{})
		for _, tool := range tbl.All() {
			for _, tag := range tool.Op.Tags {
				for _, bad := range badTags {
					if strings.EqualFold(tag, bad) {
						t.Errorf("%s: tool %s has denied tag %s", mode, tool.Name, tag)
					}
				}
			}
			for seg := range strings.SplitSeq(tool.Op.Path, "/") {
				for _, bad := range badSegments {
					if seg == bad {
						t.Errorf("%s: tool %s has denied segment %s", mode, tool.Name, seg)
					}
				}
			}
			for _, mt := range tool.Op.ResponseTypes {
				if mt == policy.EventStream {
					t.Errorf("%s: tool %s streams events", mode, tool.Name)
				}
			}
		}
	}
}
