package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

func TestExecSwitch(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		value, mode string
		want        bool
		wantErr     string
	}{
		{"", "read-write-delete", false, ""},
		{"false", "read-only", false, ""},
		{"true", "read-write-delete", true, ""},
		{"true", "read-write", false, "ARCANE_MCP_EXEC=true: container_exec needs the mode read-write-delete, but ARCANE_MCP_MODE is read-write"},
		{"true", "read-only", false, "but ARCANE_MCP_MODE is read-only"},
		{"true", "", false, "but ARCANE_MCP_MODE is read-only"},
		{"1", "read-write-delete", false, "ARCANE_MCP_EXEC must be true or false"},
		{"TRUE", "read-write-delete", false, "ARCANE_MCP_EXEC must be true or false"},
		{"yes", "read-only", false, "ARCANE_MCP_EXEC must be true or false"},
	} {
		v := baseVars()
		v["ARCANE_MCP_EXEC"], v["ARCANE_MCP_MODE"] = tt.value, tt.mode
		c, err := Load(fakeEnv(v, baseFiles()))
		if tt.wantErr == "" {
			if err != nil || c.Exec != tt.want {
				t.Errorf("%q in %q: exec %v, err %v", tt.value, tt.mode, c != nil && c.Exec, err)
			}
			continue
		}
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%q in %q: err = %v, want %q", tt.value, tt.mode, err, tt.wantErr)
		}
		if modeErr := strings.HasPrefix(tt.wantErr, "ARCANE_MCP_EXEC must"); errors.Is(err, policy.ErrExecMode) == modeErr {
			t.Errorf("%q in %q: err = %v", tt.value, tt.mode, err)
		}
	}
}
