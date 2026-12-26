package openapi

import "testing"

func TestResolveKeepsReadOnlyBesideRef(t *testing.T) {
	t.Parallel()

	root := map[string]any{"components": map[string]any{"U": map[string]any{"type": "object"}}}
	r := NewResolver(root)
	got := r.Resolve(map[string]any{"$ref": "#/components/U", "readOnly": true})
	if m, _ := got.(map[string]any); m["readOnly"] != true || m["type"] != "object" {
		t.Errorf("resolved = %v", got)
	}
	if _, ok := root["components"].(map[string]any)["U"].(map[string]any)["readOnly"]; ok {
		t.Error("the target was modified")
	}
}
