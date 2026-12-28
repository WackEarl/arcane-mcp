package tools

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

func TestLogsTailTool(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	for _, mode := range []policy.Mode{policy.ReadOnly, policy.ReadWrite, policy.ReadWriteDelete} {
		tool, ok := build(t, doc, mode, policy.File{}).Lookup(LogsTailName)
		if !ok || !tool.ReadOnly || tool.Destructive || tool.Class != policy.ClassRead {
			t.Errorf("%s: present %v, %+v", mode, ok, tool)
		}
	}

	tbl := build(t, doc, policy.ReadOnly, policy.File{})
	tail, _ := tbl.Lookup(LogsTailName)
	checkSchema(t, tail)
	props, _ := tail.InputSchema["properties"].(map[string]any)
	if diff := cmp.Diff([]string{"containerId", "id", "lines"}, keys(props)); diff != "" {
		t.Errorf("arguments (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"containerId", "id"}, tail.InputSchema["required"]); diff != "" {
		t.Errorf("required (-want +got):\n%s", diff)
	}
	download, _ := tbl.Lookup("download_container_logs")
	if _, ok := download.InputSchema["properties"].(map[string]any)["lines"]; ok || download.Tail {
		t.Error("download_container_logs changed")
	}
}

// container_logs_tail exists only next to download_container_logs, and a deny
// rule can take it away alone.
func TestLogsTailFollowsThePolicy(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	for _, tt := range []struct {
		name                 string
		file                 policy.File
		wantDownload, wantIt bool
	}{
		{"default", policy.File{}, true, true},
		{"download denied", policy.File{Deny: []string{"tool:download_container_logs"}}, false, false},
		{"tail denied", policy.File{Deny: []string{"tool:container_logs_tail"}}, true, false},
		{"tag denied", policy.File{Deny: []string{"tag:Containers"}}, false, false},
		{"path denied", policy.File{Deny: []string{"path:/agents/*/containers/*/logs/download"}}, false, false},
		{"download not allowed", policy.File{Allow: []string{"tool:container_logs_tail"}}, false, false},
		{"unsafe_allow of the tail alone", policy.File{Allow: []string{"tag:Images"}, UnsafeAllow: []string{"tool:container_logs_tail"}}, false, false},
		{"download allowed", policy.File{Allow: []string{"tool:download_container_logs"}}, true, true},
	} {
		tbl := build(t, doc, policy.ReadOnly, tt.file)
		_, download := tbl.Lookup("download_container_logs")
		_, tail := tbl.Lookup(LogsTailName)
		if download != tt.wantDownload || tail != tt.wantIt {
			t.Errorf("%s: download %v, tail %v", tt.name, download, tail)
		}
	}
}

func TestLogsTailNeedsTheOperation(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	i := slices.IndexFunc(doc.Operations, func(op openapi.Operation) bool { return op.ID == logDownloadID })
	download := doc.Operations[i]
	doc.Operations = slices.Delete(doc.Operations, i, i+1)
	if _, ok := build(t, doc, policy.ReadOnly, policy.File{}).Lookup(LogsTailName); ok {
		t.Error("container_logs_tail without its operation")
	}

	// An operation of the spec that has the name already.
	doc.Operations = append(doc.Operations, download, openapi.Operation{
		ID: "container-logs-tail", Method: "GET", Path: "/other", Tags: []string{"Containers"},
	})
	p, err := policy.Default(policy.ReadOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(doc, p); !errors.Is(err, ErrCollision) {
		t.Errorf("err = %v, want ErrCollision", err)
	}
}
