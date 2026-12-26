package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/config"
)

const toolsSpec = `{"openapi":"3.1.0","paths":{
 "/c":{"get":{"operationId":"ListC","tags":["Containers"]},"post":{"operationId":"MakeC","tags":["Containers"]}}}}`

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestToolsCommand(t *testing.T) {
	t.Parallel()

	spec := writeFile(t, "spec.json", toolsSpec)
	var out, errOut bytes.Buffer
	if code := run(t.Context(), config.OSEnv(), []string{"tools", "--spec-file", spec}, &out, &errOut); code != exitOK {
		t.Fatalf("exit = %d, stderr %q", code, errOut.String())
	}
	if got, want := out.String(), "list_c\tGET\t/c\tContainers\n"; got != want {
		t.Errorf("read-only output = %q, want %q", got, want)
	}

	// The writing modes need the catalog operations, which only a full spec
	// has.
	out.Reset()
	errOut.Reset()
	if code := run(t.Context(), config.OSEnv(), []string{"tools", "--spec-file", spec, "--mode", "read-write"}, &out, &errOut); code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errOut.String(), `catalog operation missing in the spec: tool "start_container"`) {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func TestToolsCommandErrors(t *testing.T) {
	t.Parallel()

	spec := writeFile(t, "spec.json", toolsSpec)
	bogus := writeFile(t, "p.json", `{"allow":["bogus:x"]}`)
	unknown := writeFile(t, "q.json", `{"alow":[]}`)
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{"invalid rule", []string{"tools", "--spec-file", spec, "--policy-file", bogus}, exitUsage, "policy: invalid rule bogus:x"},
		{"unknown policy field", []string{"tools", "--spec-file", spec, "--policy-file", unknown}, exitUsage, "policy"},
		{"bad mode", []string{"tools", "--spec-file", spec, "--mode", "rw"}, exitUsage, "invalid mode"},
		{"no spec", []string{"tools"}, exitUsage, "--spec-file is required"},
		{"missing spec file", []string{"tools", "--spec-file", "/nonexistent"}, exitFailure, "no such file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out, errOut bytes.Buffer
			if code := run(t.Context(), config.OSEnv(), tt.args, &out, &errOut); code != tt.wantCode {
				t.Errorf("exit = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(errOut.String(), tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", errOut.String(), tt.wantErr)
			}
			if out.Len() != 0 {
				t.Errorf("stdout = %q, want empty", out.String())
			}
		})
	}
}
