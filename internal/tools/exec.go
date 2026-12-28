package tools

import (
	"net/http"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

const (
	// ExecName is the tool that runs a command in a container.
	ExecName = "container_exec"
	// ExecPath is the terminal WebSocket of Arcane. The spec does not list
	// it, and the hard exclusions keep every such path of the spec from being
	// a tool: this constant is the one exception.
	ExecPath = "/agents/{id}/ws/containers/{containerId}/terminal"
	// MaxCommandBytes is the longest command.
	MaxCommandBytes = 8192
)

// ExecOperation is the operation behind container_exec.
func ExecOperation() openapi.Operation {
	return openapi.Operation{
		Method: http.MethodGet, Path: ExecPath, Tags: []string{"Containers"},
		Parameters: []openapi.Parameter{
			{Name: "id", In: "path", Required: true, Schema: map[string]any{"type": "string", "description": "Environment ID"}},
			{Name: "containerId", In: "path", Required: true, Schema: map[string]any{"type": "string", "description": "Container ID"}},
		},
	}
}

// execTool returns container_exec if the policy has it switched on and no deny
// rule matches.
func execTool(pol *policy.Policy) (Tool, bool) {
	op := ExecOperation()
	if !pol.Exec() || pol.Denies(policy.Candidate{Tags: op.Tags, Tool: ExecName, Path: op.Path, Method: op.Method}) {
		return Tool{}, false
	}
	return Tool{
		Name: ExecName,
		Description: "Runs one command with /bin/sh in a running container and returns its output (stdout and stderr combined) and exit code. " +
			"The command may do whatever the user of the container may do. " +
			"It has no terminal input; a status of running means the time limit ended first. " +
			"Needs the Arcane permission containers:exec.\n" + operationLine(op),
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":          op.Parameters[0].Schema,
				"containerId": op.Parameters[1].Schema,
				"command": map[string]any{
					"type": "string", "minLength": 1, "maxLength": MaxCommandBytes,
					"description": "Shell command, at most 8192 bytes; it may have several lines.",
				},
			},
			"additionalProperties": false,
			"required":             []string{"command", "containerId", "id"},
		},
		Op:          op,
		Destructive: true,
		Class:       policy.ClassDelete,
		Exec:        true,
	}, true
}
