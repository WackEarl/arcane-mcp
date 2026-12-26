package catalog

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// The names are the contract with MCPortal; they are written out on purpose.
func TestCatalogNamesExact(t *testing.T) {
	t.Parallel()

	want := map[policy.Class][]string{
		policy.ClassWrite: {
			"check_images", "create_network", "create_project", "create_volume", "deploy_project",
			"pull_image", "pull_project_images", "redeploy_container", "redeploy_project",
			"restart_container", "restart_project", "start_container", "stop_container",
			"sync_environment", "update_container", "update_project", "update_project_services",
		},
		policy.ClassDelete: {
			"delete_container", "delete_image", "delete_network", "delete_project",
			"delete_project_deployment", "delete_unused_images", "delete_unused_networks",
			"delete_unused_resources", "delete_unused_volumes", "delete_volume",
		},
	}
	got := map[policy.Class][]string{}
	for _, e := range Entries() {
		got[e.Class] = append(got[e.Class], e.Name)
	}
	for _, names := range got {
		slices.Sort(names)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestEntriesAreCopies(t *testing.T) {
	t.Parallel()

	for _, e := range Entries() {
		if len(e.Forbidden) > 0 {
			e.Forbidden[0] = "changed"
		}
	}
	for _, e := range Entries() {
		if slices.Contains(e.Forbidden, "changed") {
			t.Fatal("Entries shares the forbidden fields")
		}
	}
}
