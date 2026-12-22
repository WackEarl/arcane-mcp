package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunVersion(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer
	if code := run([]string{"version"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, exitOK, errOut.String())
	}
	if !strings.HasPrefix(out.String(), "arcane-mcp ") {
		t.Errorf("output = %q, want prefix %q", out.String(), "arcane-mcp ")
	}
}

func TestRunUnknown(t *testing.T) {
	t.Parallel()

	var out, errOut bytes.Buffer
	if code := run([]string{"bogus"}, &out, &errOut); code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
}
