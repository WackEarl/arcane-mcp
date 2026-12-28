package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/config"
)

func TestExecNeedsReadWriteDelete(t *testing.T) {
	t.Parallel()

	const specFile = "../../testdata/openapi-v3.4.2.json.gz"
	for name, tt := range map[string]struct {
		env  config.Env
		args []string
	}{
		"tools, default mode": {config.OSEnv(), []string{"tools", "--spec-file", specFile, "--exec"}},
		"tools, read-write":   {config.OSEnv(), []string{"tools", "--spec-file", specFile, "--mode", "read-write", "--exec"}},
		"serve": {serveVars(t, "127.0.0.1:0", map[string]string{
			"ARCANE_MCP_MODE": "read-write", "ARCANE_MCP_EXEC": "true",
		}), []string{"serve"}},
	} {
		var out, errOut bytes.Buffer
		if code := run(t.Context(), tt.env, tt.args, &out, &errOut); code != exitUsage || out.Len() != 0 {
			t.Errorf("%s: exit = %d, want %d, stdout %q", name, code, exitUsage, out.String())
		}
		if !strings.Contains(errOut.String(), "container_exec needs the mode read-write-delete") {
			t.Errorf("%s: stderr = %q", name, errOut.String())
		}
	}

	var out, errOut bytes.Buffer
	args := []string{"tools", "--spec-file", specFile, "--mode", "read-write-delete", "--exec"}
	if code := run(t.Context(), config.OSEnv(), args, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "\ncontainer_exec\tGET\t") {
		t.Errorf("exit = %d, stderr %q", code, errOut.String())
	}
}
