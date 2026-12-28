//go:build integration

package integration

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// TestIntegrationLogsTailAndExec runs container_logs_tail and container_exec
// against containers with different shells, with API keys that hold only the
// permissions the tools need on environment 0.
func TestIntegrationLogsTailAndExec(t *testing.T) {
	mode := string(policy.ReadWriteDelete)
	run := func(t *testing.T, name, image string, command ...string) string {
		t.Helper()
		id := docker(t, append([]string{"run", "-d", "--name", name, image}, command...)...)
		t.Cleanup(func() { removeContainer(t, name) })
		return id
	}
	const script = "echo first; echo '  second'; exec sleep 3600"
	alpine := run(t, "amcp-exec-alpine", "alpine:3.22", "sh", "-c", script)
	debian := run(t, "amcp-exec-debian", "debian:13-slim", "sh", "-c", script)
	noShell := run(t, "amcp-exec-noshell", "registry.k8s.io/pause:3.10")
	stopped := run(t, "amcp-exec-stopped", "alpine:3.22", "true")
	docker(t, "wait", stopped)

	granted := keyWith(t, "amcp-it-exec", grant{"0", "containers:logs"}, grant{"0", "containers:exec"})
	refused := keyWith(t, "amcp-it-no-exec", grant{"0", "containers:logs"})
	s := startServiceWith(t, map[string]string{"ARCANE_MCP_MODE": mode, "ARCANE_MCP_EXEC": "true", "ARCANE_API_KEY_FILE": granted})

	for image, id := range map[string]string{"alpine": alpine, "debian": debian} {
		t.Run(image, func(t *testing.T) {
			// Arcane puts a timestamp and a blank in front of every line.
			out := ok(t, s, "container_logs_tail", env0("containerId", id, "lines", 1))
			if !strings.HasSuffix(out, "Z   second\n") || strings.Count(out, "\n") != 1 {
				t.Errorf("last line = %q", out)
			}
			for command, want := range map[string]struct {
				code   int
				output string
			}{
				"echo hello-exec; exit 3":                      {3, "hello-exec\n"},
				"printf '%s\\n' 'Grüße \"$x\" !!'\necho 2 >&2": {0, "Grüße \"$x\" !!\n2\n"},
				"true " + strings.Repeat("#", 8000):            {0, ""},
			} {
				var res struct {
					Status, Output string
					ExitCode       *int
				}
				out := ok(t, s, "container_exec", env0("containerId", id, "command", command))
				if err := json.Unmarshal([]byte(out), &res); err != nil {
					t.Fatalf("%v: %.600s", err, out)
				}
				if res.Status != "done" || res.ExitCode == nil || *res.ExitCode != want.code || res.Output != want.output {
					t.Errorf("%.40q: %.600s", command, out)
				}
			}
		})
	}

	for name, id := range map[string]string{"no shell": noShell, "stopped": stopped} {
		t.Run(name, func(t *testing.T) {
			out, isErr := call(t, s, "container_exec", env0("containerId", id, "command", "echo hello-exec"))
			if !isErr || !strings.Contains(out, "the shell did not start in the container") ||
				strings.Contains(out, "HISTFILE") || strings.Contains(out, "AMB_") {
				t.Errorf("error=%v %.900s", isErr, out)
			}
			t.Logf("%.900s", out)
		})
	}

	t.Run("key without containers:exec", func(t *testing.T) {
		s := startServiceWith(t, map[string]string{"ARCANE_MCP_MODE": mode, "ARCANE_MCP_EXEC": "true", "ARCANE_API_KEY_FILE": refused})
		out, isErr := call(t, s, "container_exec", env0("containerId", alpine, "command", "echo hello-exec"))
		if !isErr || !strings.Contains(out, "Arcane HTTP 403") || !strings.Contains(out, "lacks permission") {
			t.Errorf("error=%v %.600s", isErr, out)
		}
		t.Logf("%.600s", out)
	})

	t.Run("without the switch", func(t *testing.T) {
		s := startServiceWith(t, map[string]string{"ARCANE_MCP_MODE": mode, "ARCANE_API_KEY_FILE": granted})
		list, err := s.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range list.Tools {
			if tool.Name == "container_exec" {
				t.Error("container_exec is listed")
			}
		}
	})
}
