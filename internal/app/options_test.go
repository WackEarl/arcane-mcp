package app

import (
	"testing"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/config"
)

// The write timeout has to reach both sides: the Arcane client limits the
// call with it, and the MCP server derives the timeout of its answers from it.
func TestOptionsCarryTheTimeouts(t *testing.T) {
	t.Parallel()

	cfg := &config.Config{CallTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second}
	if o := upstreamOptions(cfg, "/api", "test", nil); o.CallTimeout != cfg.CallTimeout || o.WriteTimeout != cfg.WriteTimeout {
		t.Errorf("client: call %s, write %s", o.CallTimeout, o.WriteTimeout)
	}
	if o := serverOptions(cfg, "test"); o.CallTimeout != cfg.CallTimeout || o.WriteCallTimeout != cfg.WriteTimeout {
		t.Errorf("server: call %s, write %s", o.CallTimeout, o.WriteCallTimeout)
	}
}
