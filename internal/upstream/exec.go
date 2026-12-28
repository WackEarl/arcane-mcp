package upstream

import (
	"context"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// execute runs container_exec. The switch and the mode are checked here again,
// whatever the tool table says.
func (c *Client) execute(_ context.Context, _ map[string]any) (string, error) {
	if !c.exec || c.mode != policy.ReadWriteDelete {
		return "", callErr("%v", ErrExec)
	}
	return "", callErr("container_exec is not available yet")
}
