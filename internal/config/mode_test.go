package config

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

func TestModeDefaultReadOnly(t *testing.T) {
	t.Parallel()

	c, err := Load(fakeEnv(baseVars(), baseFiles()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != policy.ReadOnly || c.WriteTimeout != 90*time.Second {
		t.Errorf("mode %q, write timeout %s", c.Mode, c.WriteTimeout)
	}
	for _, mode := range []policy.Mode{policy.ReadWrite, policy.ReadWriteDelete} {
		v := baseVars()
		v["ARCANE_MCP_MODE"] = string(mode)
		if c, err := Load(fakeEnv(v, baseFiles())); err != nil || c.Mode != mode {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

func TestModeInvalid(t *testing.T) {
	t.Parallel()

	v := baseVars()
	v["ARCANE_MCP_MODE"] = "write"
	_, err := Load(fakeEnv(v, baseFiles()))
	if !errors.Is(err, ErrInvalid) || !errors.Is(err, policy.ErrInvalidMode) ||
		!strings.Contains(err.Error(), `policy: invalid mode "write" (want read-only, read-write or read-write-delete)`) {
		t.Errorf("err = %v", err)
	}
}

func TestWriteTimeoutBounds(t *testing.T) {
	t.Parallel()

	for value, ok := range map[string]bool{"1s": true, "10m": true, "999ms": false, "10m1s": false, "0s": false, "x": false} {
		v := baseVars()
		v["ARCANE_MCP_WRITE_TIMEOUT"] = value
		_, err := Load(fakeEnv(v, baseFiles()))
		if (err == nil) != ok {
			t.Errorf("%s: err = %v", value, err)
		}
	}
}
