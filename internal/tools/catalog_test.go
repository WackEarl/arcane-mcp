package tools

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// The names per mode, written out: they are the contract with MCPortal.
var (
	wantWriteNames = []string{
		"check_images", "create_network", "create_project", "create_volume", "deploy_project",
		"pull_image", "pull_project_images", "redeploy_container", "redeploy_project",
		"restart_container", "restart_project", "start_container", "stop_container",
		"sync_environment", "update_container", "update_project", "update_project_services",
	}
	wantDeleteNames = []string{
		"delete_container", "delete_image", "delete_network", "delete_project",
		"delete_project_deployment", "delete_unused_images", "delete_unused_networks",
		"delete_unused_resources", "delete_unused_volumes", "delete_volume",
	}
)

func nonGET(tbl *Table) []string {
	var out []string
	for _, tool := range tbl.All() {
		if tool.Op.Method != http.MethodGet {
			out = append(out, tool.Name)
		}
	}
	return out
}

func sortedNames(lists ...[]string) []string {
	out := slices.Concat(lists...)
	slices.Sort(out)
	return out
}

func TestToolsPerMode(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	for _, tt := range []struct {
		mode    policy.Mode
		count   int
		writing []string
	}{
		{policy.ReadOnly, 69, nil},
		{policy.ReadWrite, 86, sortedNames(wantWriteNames)},
		{policy.ReadWriteDelete, 96, sortedNames(wantWriteNames, wantDeleteNames)},
	} {
		tbl := build(t, doc, tt.mode, policy.File{})
		if tbl.Len() != tt.count {
			t.Errorf("%s: %d tools, want %d", tt.mode, tbl.Len(), tt.count)
		}
		if diff := cmp.Diff(tt.writing, nonGET(tbl)); diff != "" {
			t.Errorf("%s: writing tools (-want +got):\n%s", tt.mode, diff)
		}
	}
}

func TestDeleteNamingConvention(t *testing.T) {
	t.Parallel()

	var got []string
	for _, tool := range build(t, loadFixture(t), policy.ReadWriteDelete, policy.File{}).All() {
		if strings.HasPrefix(tool.Name, "delete_") {
			got = append(got, tool.Name)
		}
		if tool.Destructive != strings.HasPrefix(tool.Name, "delete_") {
			t.Errorf("%s: destructive = %v", tool.Name, tool.Destructive)
		}
	}
	if diff := cmp.Diff(sortedNames(wantDeleteNames), got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

var widest = policy.File{Allow: []string{"tag:*"}, UnsafeAllow: []string{"tool:*"}}

func TestNoNonCatalogWriteTools(t *testing.T) {
	t.Parallel()

	tbl := build(t, loadFixture(t), policy.ReadWriteDelete, widest)
	if diff := cmp.Diff(sortedNames(wantWriteNames, wantDeleteNames), nonGET(tbl)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestDenyRemovesCatalogTool(t *testing.T) {
	t.Parallel()

	tbl := build(t, loadFixture(t), policy.ReadWriteDelete, policy.File{Deny: []string{"tool:delete_volume"}})
	if _, ok := tbl.Lookup("delete_volume"); ok || tbl.Len() != 95 {
		t.Errorf("delete_volume present: %v, %d tools", ok, tbl.Len())
	}
	// allow rules are for read tools and leave the catalog alone.
	tbl = build(t, loadFixture(t), policy.ReadWrite, policy.File{Allow: []string{"tag:Images"}})
	if _, ok := tbl.Lookup("start_container"); !ok {
		t.Error("an allow rule removed a catalog tool")
	}
}

func TestWriteModesKeepDenylist(t *testing.T) {
	t.Parallel()

	deniedTags := []string{"Users", "Roles", "API Keys", "Settings", "Variables", "Container Registries", "Webhooks", "Groups", "System Backups", "Auth"}
	deniedSegments := []string{
		"secrets", "secret", "env", "variables", "files", "file", "archive", "backup", "backups", "restore",
		"credentials", "keys", "tokens", "mtls", "deployment", "pair", "export",
		"ws", "websocket", "stream", "attach", "exec", "shell", "terminal", "console",
	}
	doc := loadFixture(t)
	for _, mode := range []policy.Mode{policy.ReadWrite, policy.ReadWriteDelete} {
		for _, tool := range build(t, doc, mode, policy.File{Allow: []string{"tag:*"}}).All() {
			for _, tag := range tool.Op.Tags {
				if slices.Contains(deniedTags, tag) {
					t.Errorf("%s: %s has denied tag %s", mode, tool.Name, tag)
				}
			}
			for seg := range strings.SplitSeq(tool.Op.Path, "/") {
				if slices.Contains(deniedSegments, seg) {
					t.Errorf("%s: %s has denied segment %s", mode, tool.Name, seg)
				}
			}
			if slices.Contains(tool.Op.ResponseTypes, policy.EventStream) {
				t.Errorf("%s: %s streams events", mode, tool.Name)
			}
		}
	}
}

func bodySchema(t *testing.T, tbl *Table, name string) map[string]any {
	t.Helper()
	tool, ok := tbl.Lookup(name)
	if !ok {
		t.Fatalf("%s missing", name)
	}
	body, _ := tool.InputSchema["properties"].(map[string]any)["body"].(map[string]any)
	return body
}

func keys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestCatalogSchemas(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	before, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	tbl := build(t, doc, policy.ReadWriteDelete, policy.File{})
	if after, _ := json.Marshal(doc); string(after) != string(before) {
		t.Error("building the table changed the document")
	}

	for name, want := range map[string][]string{
		"deploy_project":   {"forceRecreate", "pullPolicy"},
		"redeploy_project": {"forceRecreate", "pullPolicy"},
		"pull_image":       {"imageName", "tag"},
		"check_images":     {"imageRefs"},
		"create_volume":    {"driver", "labels", "name", "options"},
		"update_project":   {"composeContent", "envContent", "expectedComposeHash", "name", "overrideContent", "restoreRevisionId"},
	} {
		body := bodySchema(t, tbl, name)
		props, _ := body["properties"].(map[string]any)
		if diff := cmp.Diff(want, keys(props)); diff != "" {
			t.Errorf("%s body (-want +got):\n%s", name, diff)
		}
	}
	override, _ := bodySchema(t, tbl, "update_project")["properties"].(map[string]any)["overrideContent"].(map[string]any)
	if text, _ := override["description"].(string); !strings.Contains(text, "Must not be empty") {
		t.Errorf("overrideContent does not name the restriction: %q", text)
	}
	if req := bodySchema(t, tbl, "create_volume")["required"]; req != nil {
		t.Errorf("create_volume requires %v", req)
	}
	if bodySchema(t, tbl, "pull_project_images") != nil {
		t.Error("pull_project_images has a body")
	}

	catalogTools := 0
	for _, tool := range tbl.All() {
		if tool.Class == policy.ClassRead {
			continue
		}
		catalogTools++
		checkSchema(t, tool)
		props, _ := tool.InputSchema["properties"].(map[string]any)
		if _, ok := props["action"]; ok && tool.Action != "" {
			t.Errorf("%s has an action parameter", tool.Name)
		}
		data, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), `"readOnly":true`) {
			t.Errorf("%s still has a read-only property: %s", tool.Name, data)
		}
	}
	if catalogTools != 27 {
		t.Errorf("%d catalog tools, want 27", catalogTools)
	}
	check, _ := tbl.Lookup("check_images")
	if _, ok := check.InputSchema["properties"].(map[string]any)["action"]; !ok {
		t.Error("check_images lost its action parameter")
	}
}

func TestToolAnnotations(t *testing.T) {
	t.Parallel()

	for _, tool := range build(t, loadFixture(t), policy.ReadWriteDelete, policy.File{}).All() {
		wantRead := tool.Op.Method == http.MethodGet
		wantDestructive := slices.Contains(wantDeleteNames, tool.Name)
		if tool.ReadOnly != wantRead || tool.Destructive != wantDestructive {
			t.Errorf("%s: readOnly %v, destructive %v", tool.Name, tool.ReadOnly, tool.Destructive)
		}
	}
}

func TestCatalogNeedsEveryOperation(t *testing.T) {
	t.Parallel()

	doc := loadFixture(t)
	i := slices.IndexFunc(doc.Operations, func(op openapi.Operation) bool { return op.ID == "prune-all" })
	doc.Operations = slices.Delete(doc.Operations, i, i+1)
	// A mode that does not offer the tool does not need its operation.
	build(t, doc, policy.ReadWrite, policy.File{})
	p, err := policy.Default(policy.ReadWriteDelete)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(doc, p); err == nil || !strings.Contains(err.Error(), `"delete_unused_resources"`) {
		t.Errorf("err = %v, want the missing catalog entry", err)
	}
}

// Which catalog tools could reach another route of the spec through a path
// value, written out.
func TestFixedRoutes(t *testing.T) {
	t.Parallel()

	const (
		compose = "/agents/{id}/containers/compose"
		imports = "/agents/{id}/projects/import"
	)
	want := map[string][]string{
		"start_container":           {compose},
		"stop_container":            {compose},
		"restart_container":         {compose},
		"restart_project":           {imports},
		"update_project_services":   {imports},
		"delete_project_deployment": {imports},
	}
	tbl := build(t, loadFixture(t), policy.ReadWriteDelete, policy.File{})
	for _, name := range sortedNames(wantWriteNames, wantDeleteNames) {
		tool, ok := tbl.Lookup(name)
		if !ok {
			t.Errorf("%s missing", name)
			continue
		}
		if diff := cmp.Diff(want[name], tool.FixedRoutes); diff != "" {
			t.Errorf("%s: FixedRoutes (-want +got):\n%s", name, diff)
		}
	}
}
