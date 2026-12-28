package tools

import (
	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

const (
	// LogsTailName is the tool for the last lines of a container's log.
	LogsTailName = "container_logs_tail"
	// DefaultTailLines is the default of its argument "lines".
	DefaultTailLines = 200
	// MaxTailLines is the largest value of it.
	MaxTailLines = 5000

	logDownloadID = "download-container-logs"
)

// logsTail returns the tool container_logs_tail for the log download op, or
// false if a deny rule takes it away. It is only called when the policy offers
// the download itself, so it never opens a log that is locked there.
func logsTail(op openapi.Operation, pol *policy.Policy) (Tool, bool, error) {
	if pol.Denies(policy.Candidate{
		Tags: op.Tags, Tool: LogsTailName, Path: op.Path, Method: op.Method, ResponseTypes: op.ResponseTypes,
	}) {
		return Tool{}, false, nil
	}
	schema, err := inputSchema(op)
	if err != nil {
		return Tool{}, false, err
	}
	props, _ := schema["properties"].(map[string]any)
	props["lines"] = map[string]any{
		"type": "integer", "minimum": 1, "maximum": MaxTailLines, "default": DefaultTailLines,
		"description": "How many lines to return, counted from the end of the log.",
	}
	return Tool{
		Name: LogsTailName,
		Description: "Returns the last lines of a container's log. Arcane still transfers the whole log for it.\n" +
			operationLine(op),
		InputSchema: schema,
		Op:          op,
		ReadOnly:    true,
		Tail:        true,
	}, true, nil
}
