package tools

import (
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// buildExec is build in read-write-delete with container_exec switched on.
func buildExec(t *testing.T, doc *openapi.Document, f policy.File) *Table {
	t.Helper()
	p, err := policy.New(policy.ReadWriteDelete, f)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = p.WithExec(); err != nil {
		t.Fatal(err)
	}
	tbl, err := Build(doc, p)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

// Without the switch no mode and no rule makes container_exec a tool.
func TestExecNeedsTheSwitch(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	rules := []string{"tool:container_exec", "tag:Containers", "path:" + ExecPath}
	for _, mode := range []policy.Mode{policy.ReadOnly, policy.ReadWrite, policy.ReadWriteDelete} {
		for name, file := range map[string]policy.File{
			"default":      {},
			"allow":        {Allow: rules},
			"unsafe_allow": {UnsafeAllow: rules},
			"both":         {Allow: rules, UnsafeAllow: rules},
			"widest":       widest,
		} {
			tbl := build(t, doc, mode, file)
			if _, ok := tbl.Lookup(ExecName); ok {
				t.Errorf("%s, %s: container_exec is a tool", mode, name)
			}
			for _, tool := range tbl.All() {
				if tool.Exec || strings.Contains(tool.Op.Path, "/ws/") {
					t.Errorf("%s, %s: %s reaches %s", mode, name, tool.Name, tool.Op.Path)
				}
			}
		}
	}
}

func TestExecDenied(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	for _, rule := range []string{
		"tool:container_exec", "tool:CONTAINER_*", "tag:Containers",
		"path:" + strings.NewReplacer("{id}", "*", "{containerId}", "*").Replace(ExecPath),
	} {
		tbl := buildExec(t, doc, policy.File{
			Allow: []string{"tool:container_exec"}, UnsafeAllow: []string{"tool:container_exec"}, Deny: []string{rule},
		})
		if _, ok := tbl.Lookup(ExecName); ok {
			t.Errorf("deny %s leaves container_exec", rule)
		}
	}
	if _, ok := buildExec(t, doc, policy.File{Deny: []string{"tool:delete_*"}}).Lookup(ExecName); !ok {
		t.Error("a deny rule for other tools removed container_exec")
	}
}

func TestExecTool(t *testing.T) {
	t.Parallel()

	tool, ok := buildExec(t, loadFixture(t), policy.File{}).Lookup(ExecName)
	if !ok {
		t.Fatal("container_exec is missing")
	}
	checkSchema(t, tool)
	if tool.ReadOnly || !tool.Destructive || tool.Idempotent {
		t.Errorf("readOnly %v, destructive %v, idempotent %v", tool.ReadOnly, tool.Destructive, tool.Idempotent)
	}
	for _, want := range []string{"containers:exec", "whatever the user of the container may do"} {
		if !strings.Contains(tool.Description, want) {
			t.Errorf("the description lacks %q: %s", want, tool.Description)
		}
	}
}
