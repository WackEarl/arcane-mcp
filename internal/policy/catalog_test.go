package policy_test

import (
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/catalog"
	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// A default denial that hit a catalog operation would drop its tool without a
// word.
func TestCatalogOperationsPassDefaultDenials(t *testing.T) {
	t.Parallel()

	doc, err := openapi.LoadFile("../../testdata/openapi-v3.4.2.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]openapi.Operation{}
	for _, op := range doc.Operations {
		byID[op.ID] = op
	}
	p, err := policy.Default(policy.ReadWriteDelete)
	if err != nil {
		t.Fatal(err)
	}
	entries := catalog.Entries()
	if len(entries) != 27 {
		t.Fatalf("%d entries, want 27", len(entries))
	}
	for _, e := range entries {
		op, ok := byID[e.OperationID]
		if !ok {
			t.Errorf("%s: operation %s is not in the spec", e.Name, e.OperationID)
			continue
		}
		d := p.DecideCatalog(policy.Candidate{Tags: op.Tags, Tool: e.Name, Path: op.Path, Method: op.Method, ResponseTypes: op.ResponseTypes})
		if !d.Allowed {
			t.Errorf("%s: %s", e.Name, d.Reason)
		}
	}
}

// The hard exclusions and the default denials hold for catalog tools too, and
// neither allow nor unsafe_allow lifts them there.
func TestDecideCatalogDenials(t *testing.T) {
	t.Parallel()

	candidate := func(tag, path string, types ...string) policy.Candidate {
		return policy.Candidate{Tags: []string{tag}, Tool: "some_tool", Path: path, Method: "POST", ResponseTypes: types}
	}
	tests := []struct {
		name   string
		c      policy.Candidate
		reason string // "" if allowed
	}{
		{"tag", candidate("Users", "/agents/{id}/things"), "default denial of tag Users"},
		{"segment secrets", candidate("Containers", "/agents/{id}/secrets"), "default denial of path segment secrets"},
		{"segment exec", candidate("Containers", "/agents/{id}/exec"), "streaming, WebSocket and shell endpoints are never tools"},
		{"event stream", candidate("Containers", "/agents/{id}/things", policy.EventStream), "server-sent events are never tools"},
		{"allowed", candidate("Containers", "/agents/{id}/things", "application/json"), ""},
	}
	for name, file := range map[string]policy.File{
		"default policy": {},
		"widest policy":  {Allow: []string{"tag:*"}, UnsafeAllow: []string{"tool:*"}},
	} {
		p, err := policy.New(policy.ReadWriteDelete, file)
		if err != nil {
			t.Fatal(err)
		}
		for _, tt := range tests {
			want := policy.Decision{Allowed: tt.reason == "", Reason: tt.reason}
			if got := p.DecideCatalog(tt.c); got != want {
				t.Errorf("%s, %s: DecideCatalog(%+v) = %+v, want %+v", name, tt.name, tt.c, got, want)
			}
		}
	}
}
