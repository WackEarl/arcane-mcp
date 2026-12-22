package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/config"
)

func TestRunVersion(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer
	if code := run(t.Context(), config.OSEnv(), []string{"version"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, exitOK, errOut.String())
	}
	if !strings.HasPrefix(out.String(), "arcane-mcp ") {
		t.Errorf("output = %q, want prefix %q", out.String(), "arcane-mcp ")
	}
}

func TestRunUnknown(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer
	if code := run(t.Context(), config.OSEnv(), []string{"bogus"}, &out, &errOut); code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
}
