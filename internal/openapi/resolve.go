package openapi

import (
	"net/url"
	"slices"
	"strings"
)

// MaxRefDepth is the deepest chain of nested $ref that is followed. Deeper
// references, and cycles, resolve to the empty schema {}.
const MaxRefDepth = 8

// dropKeys are removed from resolved schemas: they only add size.
var dropKeys = map[string]bool{
	"example":      true,
	"examples":     true,
	"externalDocs": true,
}

// Resolver resolves local ($ref "#/...") references against a root document.
type Resolver struct {
	root map[string]any
}

// NewResolver returns a resolver for root.
func NewResolver(root map[string]any) *Resolver {
	return &Resolver{root: root}
}

// Resolve returns a deep copy of v in which every local $ref is replaced by
// its target. Unknown, non-local, cyclic and too deep references become {}.
// The input is never modified.
func (r *Resolver) Resolve(v any) any {
	return r.resolve(v, 0, nil)
}

// Lookup returns the value a local reference ("#/a/b") points to.
func (r *Resolver) Lookup(ref string) (any, bool) {
	ptr, ok := strings.CutPrefix(ref, "#")
	if !ok {
		return nil, false
	}
	if unescaped, err := url.PathUnescape(ptr); err == nil {
		ptr = unescaped
	}
	var cur any = r.root
	if ptr == "" {
		return cur, true
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil, false
	}
	for part := range strings.SplitSeq(ptr[1:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[part]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func (r *Resolver) resolve(v any, depth int, stack []string) any {
	switch t := v.(type) {
	case map[string]any:
		if ref, ok := t["$ref"].(string); ok {
			resolved := r.follow(ref, depth, stack)
			// Of the keywords beside a $ref only readOnly is kept: it decides
			// whether a property belongs in a request body.
			if m, ok := resolved.(map[string]any); ok && t["readOnly"] == true {
				m["readOnly"] = true
			}
			return resolved
		}
		out := make(map[string]any, len(t))
		for k, val := range t {
			if dropKeys[k] {
				continue
			}
			out[k] = r.resolve(val, depth, stack)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = r.resolve(val, depth, stack)
		}
		return out
	default:
		return v
	}
}

func (r *Resolver) follow(ref string, depth int, stack []string) any {
	if depth >= MaxRefDepth {
		return map[string]any{}
	}
	if slices.Contains(stack, ref) {
		return map[string]any{}
	}
	target, ok := r.Lookup(ref)
	if !ok {
		return map[string]any{}
	}
	// Copy the stack: sibling branches must not see each other's references.
	next := append(append([]string(nil), stack...), ref)
	return r.resolve(target, depth+1, next)
}
