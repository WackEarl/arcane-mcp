package policy

import (
	"errors"
	"strings"
	"testing"
)

func cand(method, path, tool string, tags ...string) Candidate {
	return Candidate{Method: method, Path: path, Tool: tool, Tags: tags}
}

func mustPolicy(t *testing.T, mode Mode, f File) *Policy {
	t.Helper()
	p, err := New(mode, f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyDefaults(t *testing.T) {
	t.Parallel()

	ro := mustPolicy(t, ReadOnly, File{})
	tests := []struct {
		name string
		c    Candidate
		want bool
	}{
		{"containers list", cand("GET", "/environments/{id}/containers", "list_containers", "Containers"), true},
		{"tag case is ignored", cand("GET", "/x", "x", "containers"), true},
		{"unknown tag is invisible", cand("GET", "/x", "x", "Brand New"), false},
		{"no tag", cand("GET", "/x", "x"), false},
		{"post removed in read-only", cand("POST", "/x", "x", "Containers"), false},
		{"head is not exposed", cand("HEAD", "/x", "x", "Containers"), false},
		{"denied tag next to allowed tag", cand("GET", "/x", "x", "Containers", "Settings"), false},
		{"denied path segment", cand("GET", "/environments/{id}/containers/{cid}/secrets", "x", "Containers"), false},
		{"environments is not env", cand("GET", "/environments/{id}", "x", "Environments"), true},
		{"parameter is not a segment", cand("GET", "/containers/{env}", "x", "Containers"), true},
		{"exec segment", cand("GET", "/containers/{id}/exec", "x", "Containers"), false},
		{"ws segment", cand("GET", "/environments/{id}/ws/containers", "x", "Containers"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ro.Decide(tt.c); got.Allowed != tt.want {
				t.Errorf("allowed = %v (%s), want %v", got.Allowed, got.Reason, tt.want)
			}
		})
	}
}

func TestDefaultDenyTagsAndSegments(t *testing.T) {
	t.Parallel()

	p := mustPolicy(t, ReadWrite, File{})
	for _, tag := range DefaultDenyTags() {
		if p.Decide(cand("GET", "/a", "a", "Containers", tag)).Allowed {
			t.Errorf("tag %q is not denied", tag)
		}
	}
	for _, seg := range DefaultDenySegments() {
		if p.Decide(cand("GET", "/containers/"+seg, "a", "Containers")).Allowed {
			t.Errorf("segment %q is not denied", seg)
		}
	}
	for _, seg := range HardExcludedSegments() {
		unsafe := mustPolicy(t, ReadWrite, File{UnsafeAllow: []string{"path:/*/*"}})
		if unsafe.Decide(cand("GET", "/containers/"+seg, "a", "Containers")).Allowed {
			t.Errorf("hard exclusion %q was lifted by unsafe_allow", seg)
		}
	}
}

func TestDefaultDenyEventStream(t *testing.T) {
	t.Parallel()

	c := cand("GET", "/containers", "a", "Containers")
	c.ResponseTypes = []string{"application/json", EventStream}
	p := mustPolicy(t, ReadWrite, File{UnsafeAllow: []string{"tool:a"}, Allow: []string{"tool:a"}})
	if p.Decide(c).Allowed {
		t.Error("an event-stream operation became a tool")
	}
}

func TestPolicyDenyBeatsAllow(t *testing.T) {
	t.Parallel()

	p := mustPolicy(t, ReadOnly, File{Deny: []string{"tool:list_*"}})
	if p.Decide(cand("GET", "/x", "list_containers", "Containers")).Allowed {
		t.Error("deny rule did not win over the default allowlist")
	}
	p = mustPolicy(t, ReadOnly, File{Allow: []string{"tag:Containers"}, Deny: []string{"tag:containers&method:GET"}})
	if p.Decide(cand("GET", "/x", "x", "Containers")).Allowed {
		t.Error("deny rule did not win over an explicit allow rule")
	}
}

func TestPolicyAllowReplacesDefault(t *testing.T) {
	t.Parallel()

	p := mustPolicy(t, ReadOnly, File{Allow: []string{"tag:Images"}})
	if p.Decide(cand("GET", "/x", "x", "Containers")).Allowed {
		t.Error("the default allowlist still applies next to allow")
	}
	if !p.Decide(cand("GET", "/x", "x", "Images")).Allowed {
		t.Error("allow rule does not allow")
	}
	// allow does not lift default denials.
	p = mustPolicy(t, ReadOnly, File{Allow: []string{"tag:Settings"}})
	if p.Decide(cand("GET", "/x", "x", "Settings")).Allowed {
		t.Error("allow lifted a default denial")
	}
}

func TestPolicyUnsafeAllowLiftsOneOperation(t *testing.T) {
	t.Parallel()

	p := mustPolicy(t, ReadOnly, File{UnsafeAllow: []string{"tool:get_settings_public"}})
	if !p.Decide(cand("GET", "/settings/public", "get_settings_public", "Settings")).Allowed {
		t.Error("unsafe_allow did not lift its operation")
	}
	if p.Decide(cand("GET", "/settings", "get_settings", "Settings")).Allowed {
		t.Error("unsafe_allow lifted another operation of the tag")
	}
	// Mode still applies.
	if p.Decide(cand("POST", "/settings/public", "get_settings_public", "Settings")).Allowed {
		t.Error("unsafe_allow overrode the mode")
	}
	// Deny still wins.
	p = mustPolicy(t, ReadOnly, File{UnsafeAllow: []string{"tag:Settings"}, Deny: []string{"tool:get_settings"}})
	if p.Decide(cand("GET", "/settings", "get_settings", "Settings")).Allowed {
		t.Error("deny did not win over unsafe_allow")
	}
}

func TestPolicyReadOnlyBeatsAllow(t *testing.T) {
	t.Parallel()

	p := mustPolicy(t, ReadOnly, File{Allow: []string{"tag:Containers"}, UnsafeAllow: []string{"tag:Containers"}})
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"} {
		if p.Decide(cand(m, "/x", "x", "Containers")).Allowed {
			t.Errorf("%s survived read-only mode", m)
		}
	}
	rw := mustPolicy(t, ReadWrite, File{})
	if rw.Decide(cand("DELETE", "/x", "x", "Containers")).Allowed {
		t.Error("read-write let a DELETE operation of the spec through")
	}
}

func TestPolicyRuleSyntax(t *testing.T) {
	t.Parallel()

	c := cand("GET", "/environments/{id}/containers", "list_containers", "Containers")
	tests := []struct {
		rule string
		want bool
	}{
		{"tag:Containers", true},
		{"tag:CONTAIN*", true},
		{"tool:list_*", true},
		{"path:/environments/*/containers", true},
		{"path:/environments/*", false}, // * does not cross /
		{"path:/*/*/containers", true},
		{"method:get", true},
		{"method:POST", false},
		{"tag:Containers&method:GET", true},
		{"tag:Containers&method:POST", false},
		{"tag:Images&method:GET", false},
	}
	for _, tt := range tests {
		t.Run(tt.rule, func(t *testing.T) {
			t.Parallel()
			r, err := ParseRule(tt.rule)
			if err != nil {
				t.Fatal(err)
			}
			if got := r.Matches(c); got != tt.want {
				t.Errorf("Matches = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPolicyInvalid(t *testing.T) {
	t.Parallel()

	for _, rule := range []string{"", "bogus:x", "tag", "tag:", "tag:[", "path:x", "method:FETCH", "tag:a&", "&", "tag:a&bogus:b"} {
		t.Run(rule, func(t *testing.T) {
			t.Parallel()
			_, err := ParseRule(rule)
			if !errors.Is(err, ErrInvalidRule) {
				t.Fatalf("err = %v, want ErrInvalidRule", err)
			}
			if !strings.HasPrefix(err.Error(), "policy: invalid rule "+rule) {
				t.Errorf("message = %q", err)
			}
		})
	}
	if _, err := New(ReadOnly, File{Allow: []string{"bogus:x"}}); !errors.Is(err, ErrInvalidRule) {
		t.Errorf("New with bad allow rule: %v", err)
	}
	if _, err := New("rw", File{}); !errors.Is(err, ErrInvalidMode) {
		t.Errorf("New with bad mode: %v", err)
	}
	if _, err := New(ReadOnly, File{RedactPatterns: []string{"("}}); err == nil {
		t.Error("bad redact pattern accepted")
	}
}

func TestPolicyFile(t *testing.T) {
	t.Parallel()

	f, err := ParseFile(strings.NewReader(`{"allow":["tag:Images"],"deny":["tool:x"],"unsafe_allow":["tool:y"],"redact_patterns":["foo\\d+"]}`))
	if err != nil {
		t.Fatal(err)
	}
	p := mustPolicy(t, ReadOnly, f)
	if got := len(p.RedactPatterns()); got != 1 {
		t.Errorf("redact patterns = %d, want 1", got)
	}

	for name, in := range map[string]string{
		"unknown field": `{"alow":[]}`,
		"not an object": `[]`,
		"trailing":      `{} {}`,
		"empty":         ``,
		"wrong type":    `{"allow":"tag:x"}`,
	} {
		if _, err := ParseFile(strings.NewReader(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDefaultListsAreCopies(t *testing.T) {
	t.Parallel()

	DefaultAllowTags()[0] = "changed"
	if DefaultAllowTags()[0] == "changed" {
		t.Error("DefaultAllowTags returns the internal slice")
	}
}

func FuzzParseRule(f *testing.F) {
	for _, s := range []string{"tag:a", "tag:a&method:GET", "path:/a/*", "tool:[a-z]*", "bogus:x", "", "&&", "tag:[", "path:/\\"} {
		f.Add(s)
	}
	c := cand("GET", "/a/b", "tool", "Tag")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRule(s)
		if err != nil {
			if !errors.Is(err, ErrInvalidRule) {
				t.Fatalf("error %v does not wrap ErrInvalidRule", err)
			}
			return
		}
		_ = r.Matches(c) // must not panic
	})
}
