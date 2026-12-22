// Package tools turns OpenAPI operations plus a policy into the table of MCP
// tools: stable names, input schemas and annotations.
//
// The table is built once at start and never changes afterwards.
package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
)

const (
	// MaxNameLen is the longest tool name; some MCP clients reject more.
	MaxNameLen = 64
	// MaxDescriptionBytes bounds summary plus description of a tool.
	MaxDescriptionBytes = 1024

	shortPrefixLen = 57
)

var (
	// ErrCollision means two operations got the same tool name.
	ErrCollision = errors.New("tool name collision")
	// ErrParameter means an operation has parameters that cannot be mapped to
	// one flat input schema.
	ErrParameter = errors.New("unusable parameters")
)

// Tool is one MCP tool bound to exactly one operation.
type Tool struct {
	Name        string
	Description string
	// InputSchema is a JSON schema of type object with additionalProperties
	// false.
	InputSchema map[string]any
	// Op is the operation the tool calls; method, path and host of a call
	// never come from the arguments.
	Op openapi.Operation

	ReadOnly    bool // MCP readOnlyHint
	Destructive bool // MCP destructiveHint
	Idempotent  bool // MCP idempotentHint
}

// Tag is the first tag of the operation, or "".
func (t Tool) Tag() string {
	if len(t.Op.Tags) == 0 {
		return ""
	}
	return t.Op.Tags[0]
}

// Line is the tab-separated golden-file line of the tool.
func (t Tool) Line() string {
	return strings.Join([]string{t.Name, t.Op.Method, t.Op.Path, t.Tag()}, "\t")
}

// Table is the immutable list of tools, sorted by name.
type Table struct {
	tools  []Tool
	byName map[string]int
}

// All returns the tools sorted by name. The slice is a copy.
func (t *Table) All() []Tool { return slices.Clone(t.tools) }

// Len returns the number of tools.
func (t *Table) Len() int { return len(t.tools) }

// Lookup returns the tool with the given name.
func (t *Table) Lookup(name string) (Tool, bool) {
	i, ok := t.byName[name]
	if !ok {
		return Tool{}, false
	}
	return t.tools[i], true
}

// Build creates the tool table of doc under pol.
func Build(doc *openapi.Document, pol *policy.Policy) (*Table, error) {
	var tools []Tool
	owner := map[string]openapi.Operation{}
	for _, op := range doc.Operations {
		name := Name(op)
		if name == "" || op.OtherBody {
			// No name, or a body (multipart, octet-stream) that a JSON tool
			// call cannot carry.
			continue
		}
		d := pol.Decide(policy.Candidate{
			Tags:          op.Tags,
			Tool:          name,
			Path:          op.Path,
			Method:        op.Method,
			ResponseTypes: op.ResponseTypes,
		})
		if !d.Allowed {
			continue
		}
		if first, dup := owner[name]; dup {
			return nil, fmt.Errorf("%w: %q is %s %s and %s %s", ErrCollision, name,
				first.Method, first.Path, op.Method, op.Path)
		}
		owner[name] = op
		schema, err := inputSchema(op)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", op.Method, op.Path, err)
		}
		tools = append(tools, Tool{
			Name:        name,
			Description: description(op),
			InputSchema: schema,
			Op:          op,
			ReadOnly:    op.Method == http.MethodGet || op.Method == http.MethodHead,
			Destructive: op.Method == http.MethodDelete,
			Idempotent:  op.Method == http.MethodPut || op.Method == http.MethodDelete,
		})
	}
	slices.SortFunc(tools, func(a, b Tool) int { return strings.Compare(a.Name, b.Name) })
	t := &Table{tools: tools, byName: make(map[string]int, len(tools))}
	for i, tool := range tools {
		t.byName[tool.Name] = i
	}
	return t, nil
}

// Name returns the tool name of an operation: the operationId in snake_case,
// or <method>_<path> if there is none, shortened to MaxNameLen with a hash.
// It returns "" if no name can be derived.
func Name(op openapi.Operation) string {
	base := op.ID
	if base == "" {
		base = op.Method + "_" + op.Path
	}
	name := snake(base)
	if len(name) > MaxNameLen {
		sum := sha256.Sum256([]byte(base))
		name = strings.TrimRight(name[:shortPrefixLen], "_") + "_" + hex.EncodeToString(sum[:])[:6]
	}
	return name
}

// snake converts CamelCase, kebab-case and paths to snake_case: ASCII letters
// and digits only, words joined by one underscore.
func snake(s string) string {
	var b strings.Builder
	runes := []rune(s)
	lastUnderscore := true // no leading underscore
	for i, r := range runes {
		switch {
		case r >= 'A' && r <= 'Z':
			if i > 0 && !lastUnderscore {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || (prev >= 'A' && prev <= 'Z' && nextLower) {
					b.WriteByte('_')
				}
			}
			b.WriteRune(r + ('a' - 'A'))
			lastUnderscore = false
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastUnderscore = false
		default:
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	return strings.TrimRight(b.String(), "_")
}

func description(op openapi.Operation) string {
	text := strings.TrimSpace(strings.TrimSpace(op.Summary) + "\n\n" + strings.TrimSpace(op.Description))
	if len(text) > MaxDescriptionBytes {
		text = text[:MaxDescriptionBytes]
		for !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
	}
	tag := ""
	if len(op.Tags) > 0 {
		tag = op.Tags[0]
	}
	line := fmt.Sprintf("Arcane %s %s (tag: %s)", op.Method, op.Path, tag)
	if text == "" {
		return line
	}
	return text + "\n" + line
}

func inputSchema(op openapi.Operation) (map[string]any, error) {
	props := map[string]any{}
	required := []string{}
	for _, p := range op.Parameters {
		if p.Name == "body" {
			return nil, fmt.Errorf("%w: a parameter is named body", ErrParameter)
		}
		if _, dup := props[p.Name]; dup {
			return nil, fmt.Errorf("%w: %q is both a path and a query parameter", ErrParameter, p.Name)
		}
		props[p.Name] = p.Schema
		if p.Required {
			required = append(required, p.Name)
		}
	}
	if op.Body != nil {
		props["body"] = op.Body.Schema
		if op.Body.Required {
			required = append(required, "body")
		}
	}
	slices.Sort(required)
	schema := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema, nil
}

// Golden renders the table as the golden file: one line per tool, sorted by
// name, each ending in a newline.
func Golden(t *Table) string {
	var b strings.Builder
	for _, tool := range t.tools {
		b.WriteString(tool.Line())
		b.WriteByte('\n')
	}
	return b.String()
}
