package app

import (
	"testing"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/config"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// The mode and the write timeout have to reach both sides: the Arcane client
// checks the mode again and limits the call, and the MCP server reports the
// mode and derives the timeout of its answers from the limit.
func TestOptionsCarryModeAndTimeouts(t *testing.T) {
	t.Parallel()

	for _, mode := range []policy.Mode{policy.ReadOnly, policy.ReadWrite, policy.ReadWriteDelete} {
		cfg := &config.Config{Mode: mode, CallTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second}
		if o := upstreamOptions(cfg, "/api", "test", nil); o.Mode != mode || o.CallTimeout != cfg.CallTimeout || o.WriteTimeout != cfg.WriteTimeout {
			t.Errorf("upstreamOptions(%s): mode %s, call %s, write %s", mode, o.Mode, o.CallTimeout, o.WriteTimeout)
		}
		if o := serverOptions(cfg, "test"); o.Mode != mode || o.CallTimeout != cfg.CallTimeout || o.WriteCallTimeout != cfg.WriteTimeout {
			t.Errorf("serverOptions(%s): mode %s, call %s, write %s", mode, o.Mode, o.CallTimeout, o.WriteCallTimeout)
		}
	}
}
