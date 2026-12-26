package tools

import (
	"slices"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// TestDefaultDenyFixtureWideAllow builds the tables of the real spec with the
// widest allow rule, the only case in which the denials do the work. The
// lists are literals: see internal/policy/denylists_test.go.
func TestDefaultDenyFixtureWideAllow(t *testing.T) {
	t.Parallel()

	deniedTags := []string{
		"Users", "Roles", "API Keys", "Auth", "OIDC", "Passkeys", "MFA", "Settings",
		"System Backups", "S3 Destinations", "Federated Credentials", "Variables",
		"Container Registries", "Notifications", "Webhooks", "Customize",
		"Mobile Push", "Uploads", "Builds", "Project Workspace", "Volume Workspace",
		"Volume Backup", "Application Images", "Swarm", "GitOps Syncs", "Templates",
		"Diagnostics", "JobSchedules", "Project Backup", "Build Workspace", "Enrollment",
		"Git Repositories", "Playwright", "Groups",
	}
	deniedSegments := []string{
		"secrets", "secret", "env", "variables", "files", "file", "archive",
		"backup", "backups", "restore", "credentials", "keys", "tokens",
		"mtls", "deployment", "pair", "export",
		"ws", "websocket", "stream", "attach", "exec", "shell", "terminal", "console",
	}

	doc := loadFixture(t)
	for _, mode := range []policy.Mode{policy.ReadOnly, policy.ReadWrite, policy.ReadWriteDelete} {
		tbl := build(t, doc, mode, policy.File{Allow: []string{"tag:*"}})
		// Counter-check: an empty table would pass every assertion below.
		if _, ok := tbl.Lookup("list_containers"); !ok || tbl.Len() == 0 {
			t.Fatalf("%s: %d tools, list_containers present: %v", mode, tbl.Len(), ok)
		}
		for _, tool := range tbl.All() {
			for _, tag := range tool.Op.Tags {
				if slices.ContainsFunc(deniedTags, func(d string) bool { return strings.EqualFold(d, tag) }) {
					t.Errorf("%s: tool %s has denied tag %s", mode, tool.Name, tag)
				}
			}
			for seg := range strings.SplitSeq(tool.Op.Path, "/") {
				if slices.Contains(deniedSegments, seg) {
					t.Errorf("%s: tool %s has denied segment %s", mode, tool.Name, seg)
				}
			}
			if slices.Contains(tool.Op.ResponseTypes, policy.EventStream) {
				t.Errorf("%s: tool %s streams events", mode, tool.Name)
			}
		}
	}
}
