package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// The wanted lists are literals on purpose. A test that ranged over
// DefaultDenyTags() or DefaultDenySegments() would shrink together with the
// list it is meant to check and stay green when an entry is removed.
var (
	wantDenyTags = []string{
		"Users", "Roles", "API Keys", "Auth", "OIDC", "Passkeys", "MFA", "Settings",
		"System Backups", "S3 Destinations", "Federated Credentials", "Variables",
		"Container Registries", "Notifications", "Webhooks", "Customize",
		"Mobile Push", "Uploads", "Builds", "Project Workspace", "Volume Workspace",
		"Volume Backup", "Application Images", "Swarm", "GitOps Syncs", "Templates",
		"Diagnostics", "JobSchedules", "Project Backup", "Build Workspace", "Enrollment",
		"Git Repositories", "Playwright", "Groups",
	}
	wantDenySegments = []string{
		"secrets", "secret", "env", "variables", "files", "file", "archive",
		"backup", "backups", "restore", "credentials", "keys", "tokens",
		"mtls", "deployment", "pair", "export",
	}
	wantHardSegments = []string{
		"ws", "websocket", "stream", "attach", "exec", "shell", "terminal", "console",
	}
)

// wideAllow is a policy that allows every tag, so that only the denials
// stand between an operation and the tool table.
func wideAllow(t *testing.T, unsafe ...string) *Policy {
	t.Helper()
	return mustPolicy(t, ReadWrite, File{Allow: []string{"tag:*"}, UnsafeAllow: unsafe})
}

func TestDefaultDenyListsAreExact(t *testing.T) {
	t.Parallel()

	sorted := func(s []string) []string {
		s = slices.Clone(s)
		slices.Sort(s)
		return s
	}
	for name, l := range map[string]struct{ want, got []string }{
		"tags":          {wantDenyTags, DefaultDenyTags()},
		"segments":      {wantDenySegments, DefaultDenySegments()},
		"hard segments": {wantHardSegments, HardExcludedSegments()},
	} {
		if diff := cmp.Diff(sorted(l.want), sorted(l.got)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}
}

func TestDefaultDenyEachTagUnderWideAllow(t *testing.T) {
	t.Parallel()

	for _, tag := range wantDenyTags {
		t.Run(tag, func(t *testing.T) {
			t.Parallel()
			c := cand("GET", "/a", "a", tag)
			d := wideAllow(t).Decide(c)
			if d.Allowed || !strings.Contains(d.Reason, "default denial of tag "+tag) {
				t.Errorf("decision = %+v, want the default denial of tag %s", d, tag)
			}
			if d := wideAllow(t, "tool:a").Decide(c); !d.Allowed {
				t.Errorf("with unsafe_allow: %+v, so something else blocks the candidate", d)
			}
			if d := wideAllow(t).Decide(cand("GET", "/a", "a", strings.ToLower(tag))); d.Allowed {
				t.Errorf("lower case %q is allowed", strings.ToLower(tag))
			}
		})
	}
}

func TestDefaultDenyEachSegmentUnderWideAllow(t *testing.T) {
	t.Parallel()

	for _, seg := range wantDenySegments {
		t.Run(seg, func(t *testing.T) {
			t.Parallel()
			path := "/agents/{id}/containers/" + seg
			c := cand("GET", path, "a", "Containers")
			d := wideAllow(t).Decide(c)
			if d.Allowed || d.Reason != "default denial of path segment "+seg {
				t.Errorf("decision = %+v, want the default denial of segment %s", d, seg)
			}
			if d := wideAllow(t, "tool:a").Decide(c); !d.Allowed {
				t.Errorf("with unsafe_allow: %+v, so something else blocks the candidate", d)
			}
			if d := wideAllow(t).Decide(cand("GET", "/agents/{id}/containers/"+strings.ToUpper(seg), "a", "Containers")); d.Allowed {
				t.Errorf("upper case %q is allowed", strings.ToUpper(seg))
			}
			// A segment matches only as a whole: "environments" is not "env".
			if d := wideAllow(t).Decide(cand("GET", path+"ironments", "a", "Containers")); !d.Allowed {
				t.Errorf("similar segment %q is denied: %s", seg+"ironments", d.Reason)
			}
		})
	}
}

func TestHardExclusionEachSegmentUnderWideAllow(t *testing.T) {
	t.Parallel()

	for _, seg := range wantHardSegments {
		t.Run(seg, func(t *testing.T) {
			t.Parallel()
			c := cand("GET", "/agents/{id}/containers/"+seg, "a", "Containers")
			for _, p := range []*Policy{wideAllow(t), wideAllow(t, "tool:a")} {
				d := p.Decide(c)
				if d.Allowed || !strings.Contains(d.Reason, "never tools") {
					t.Errorf("decision = %+v, want a hard exclusion", d)
				}
			}
		})
	}
}
