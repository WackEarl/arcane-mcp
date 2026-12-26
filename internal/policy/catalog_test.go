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
