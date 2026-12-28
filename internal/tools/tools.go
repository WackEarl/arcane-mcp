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

	"github.com/WackEarl/arcane-mcp/internal/catalog"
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
	// ErrCatalog means the spec lacks an operation of the catalog, so that a
	// tool would silently disappear.
	ErrCatalog = errors.New("catalog operation missing in the spec")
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

	// Tail is set for container_logs_tail: the answer is cut to the last
	// lines, whose number is the argument "lines".
	Tail bool
	// Exec is set for container_exec, the only tool that is not an operation
	// of the spec.
	Exec bool

	// The fields below are set for catalog tools only, except the class of
	// container_exec; see catalog.Entry.
	Class     policy.Class
	Action    string
	Forbidden []string
	// NonBlank are body fields that must not be sent empty.
	NonBlank  []string
	NoBody    bool
	Stream    bool
	Multipart bool
	// FixedRoutes are the path templates of other operations that a value of
	// a path parameter could reach: same method and number of segments, but
	// fixed text where this tool has a parameter.
	FixedRoutes []string
}

// ReservedParam returns the name of a path parameter whose value makes the
// filled path that of one of the FixedRoutes, or "" if there is none.
func (t Tool) ReservedParam(values map[string]string) string {
	own := strings.Split(t.Op.Path, "/")
	for _, route := range t.FixedRoutes {
		hit := ""
		for i, seg := range strings.Split(route, "/") {
			name, isParam := pathParam(own[i])
			if _, open := pathParam(seg); !isParam || open {
				continue
			}
			if values[name] != seg {
				hit = ""
				break
			}
			hit = name
		}
		if hit != "" {
			return hit
		}
	}
	return ""
}

// pathParam returns the name of a path segment that is a parameter.
func pathParam(seg string) (string, bool) {
	name, ok := strings.CutPrefix(seg, "{")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(name, "}")
}

// fixedRoutes finds the FixedRoutes of op among all operations of the spec,
// also those that are never tools: Arcane serves them all.
func fixedRoutes(op openapi.Operation, all []openapi.Operation) []string {
	var out []string
	own := strings.Split(op.Path, "/")
	for _, other := range all {
		segs := strings.Split(other.Path, "/")
		if other.Method != op.Method || other.Path == op.Path || len(segs) != len(own) {
			continue
		}
		reachable, fixed := true, false
		for i, seg := range segs {
			if _, isParam := pathParam(own[i]); !isParam {
				reachable = reachable && seg == own[i]
			} else if _, open := pathParam(seg); !open {
				fixed = true
			}
		}
		if reachable && fixed {
			out = append(out, other.Path)
		}
	}
	return out
}

// Tag is the first tag of the operation, or "".
func (t Tool) Tag() string {
	if len(t.Op.Tags) == 0 {
		return ""
	}
	return t.Op.Tags[0]
}

// Line is the tab-separated golden-file line of the tool. A fixed action is
// shown as a query on the path.
func (t Tool) Line() string {
	path := t.Op.Path
	if t.Action != "" {
		path += "?action=" + t.Action
	}
	return strings.Join([]string{t.Name, t.Op.Method, path, t.Tag()}, "\t")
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
	var tools, derived []Tool // derived: tools beyond one per operation
	owner := map[string]openapi.Operation{}
	for _, op := range doc.Operations {
		name := Name(op)
		if name == "" || op.OtherBody || op.Method != http.MethodGet {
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
			ReadOnly:    true,
		})
		if op.ID != logDownloadID {
			continue
		}
		tail, ok, err := logsTail(op, pol)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", op.Method, op.Path, err)
		}
		if ok {
			derived = append(derived, tail)
		}
	}
	if tool, ok := execTool(pol); ok {
		derived = append(derived, tool)
	}
	for _, tool := range derived {
		if first, dup := owner[tool.Name]; dup {
			return nil, fmt.Errorf("%w: %q is %s %s and %s %s", ErrCollision, tool.Name,
				first.Method, first.Path, tool.Op.Method, tool.Op.Path)
		}
		owner[tool.Name] = tool.Op
		tools = append(tools, tool)
	}
	written, err := catalogTools(doc, pol, owner)
	if err != nil {
		return nil, err
	}
	tools = append(tools, written...)
	slices.SortFunc(tools, func(a, b Tool) int { return strings.Compare(a.Name, b.Name) })
	t := &Table{tools: tools, byName: make(map[string]int, len(tools))}
	for i, tool := range tools {
		t.byName[tool.Name] = i
	}
	return t, nil
}

// catalogTools builds the writing and deleting tools the mode allows. owner
// holds the names that are taken.
func catalogTools(doc *openapi.Document, pol *policy.Policy, owner map[string]openapi.Operation) ([]Tool, error) {
	byID := map[string]openapi.Operation{}
	for _, op := range doc.Operations {
		if op.ID != "" {
			byID[op.ID] = op
		}
	}
	var out []Tool
	for _, e := range catalog.Entries() {
		if !pol.Mode().Allows(e.Class) {
			continue
		}
		op, ok := byID[e.OperationID]
		if !ok {
			return nil, fmt.Errorf("%w: tool %q needs the operation %q", ErrCatalog, e.Name, e.OperationID)
		}
		d := pol.DecideCatalog(policy.Candidate{
			Tags:          op.Tags,
			Tool:          e.Name,
			Path:          op.Path,
			Method:        op.Method,
			ResponseTypes: op.ResponseTypes,
		})
		if !d.Allowed {
			continue
		}
		if first, dup := owner[e.Name]; dup {
			return nil, fmt.Errorf("%w: %q is %s %s and %s %s", ErrCollision, e.Name,
				first.Method, first.Path, op.Method, op.Path)
		}
		owner[e.Name] = op
		schema, err := catalogSchema(e, op)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", op.Method, op.Path, err)
		}
		kind := "Write tool"
		if e.Class == policy.ClassDelete {
			kind = "Delete tool"
		}
		out = append(out, Tool{
			Name: e.Name,
			Description: fmt.Sprintf("%s. %s Needs the Arcane permission %s.\nArcane %s %s (tag: %s)",
				kind, e.Effect, e.Permission, op.Method, op.Path, Tool{Op: op}.Tag()),
			InputSchema: schema,
			Op:          op,
			Destructive: e.Class == policy.ClassDelete,
			Idempotent:  op.Method == http.MethodDelete,
			Class:       e.Class,
			Action:      e.Action,
			Forbidden:   e.Forbidden,
			NonBlank:    e.NonBlank,
			NoBody:      e.NoBody,
			Stream:      e.Stream,
			Multipart:   e.Multipart,
			FixedRoutes: fixedRoutes(op, doc.Operations),
		})
	}
	return out, nil
}

// catalogSchema is the input schema of a catalog tool: that of the operation
// without the fixed action, the forbidden fields and every read-only
// property.
func catalogSchema(e catalog.Entry, op openapi.Operation) (map[string]any, error) {
	if e.Multipart {
		return createProjectSchema(), nil
	}
	if e.Action != "" {
		op.Parameters = slices.DeleteFunc(slices.Clone(op.Parameters), func(p openapi.Parameter) bool {
			return p.In == "query" && p.Name == "action"
		})
	}
	if e.NoBody {
		op.Body = nil
	}
	schema, err := inputSchema(op)
	if err != nil || op.Body == nil {
		return schema, err
	}
	// writable copies, so the schema of the document stays as it is.
	body, _ := writable(op.Body.Schema).(map[string]any)
	if fields, ok := body["properties"].(map[string]any); ok {
		for _, name := range e.Forbidden {
			delete(fields, name)
		}
		for _, name := range e.NonBlank {
			if field, ok := fields[name].(map[string]any); ok {
				field["description"] = "Must not be empty or blank, that would delete the file. Leave the field out to keep it."
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	props["body"] = body
	return schema, nil
}

// writable returns a copy of a schema without the read-only properties, at
// every depth, also in "required".
func writable(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = writable(val)
		}
		props, ok := t["properties"].(map[string]any)
		if !ok {
			return out
		}
		kept := map[string]any{}
		for name, p := range props {
			if m, ok := p.(map[string]any); !ok || m["readOnly"] != true {
				kept[name] = writable(p)
			}
		}
		out["properties"] = kept
		if req, ok := t["required"].([]any); ok {
			required := []any{}
			for _, r := range req {
				if name, _ := r.(string); kept[name] != nil {
					required = append(required, r)
				}
			}
			if len(required) > 0 {
				out["required"] = required
			} else {
				delete(out, "required")
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = writable(val)
		}
		return out
	}
	return v
}

// createProjectSchema is the flat input of create_project; the client builds
// the multipart body from it.
func createProjectSchema() map[string]any {
	str := func() map[string]any { return map[string]any{"type": "string"} }
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"id":             str(),
			"name":           str(),
			"composeContent": str(),
			"envContent":     str(),
			"tags":           map[string]any{"type": "array", "items": str()},
		},
		"additionalProperties": false,
		"required":             []string{"composeContent", "id", "name"},
	}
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
	line := operationLine(op)
	if text == "" {
		return line
	}
	return text + "\n" + line
}

// operationLine is the last line of a description: what the tool calls.
func operationLine(op openapi.Operation) string {
	return fmt.Sprintf("Arcane %s %s (tag: %s)", op.Method, op.Path, Tool{Op: op}.Tag())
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
