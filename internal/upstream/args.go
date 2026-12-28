// Package upstream calls the Arcane API on behalf of MCP tools.
//
// A tool is bound to exactly one operation: the method, the path template
// and the host never come from call arguments. Arguments fill path parameters
// (validated strictly), query parameters (type-checked against the spec) and
// the JSON body.
package upstream

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// MaxPathParamLen is the longest accepted path parameter value.
const MaxPathParamLen = 256

// MaxBodyBytes is the largest request body.
const MaxBodyBytes = 1 << 20

// ArgError is a problem with the arguments of a call. Its message is safe to
// show to the caller and never contains an argument value.
type ArgError struct{ Msg string }

func (e *ArgError) Error() string { return e.Msg }

func argErr(format string, a ...any) error { return &ArgError{Msg: fmt.Sprintf(format, a...)} }

// ValidatePathParam checks a path parameter value: 1 to 256 characters of
// [A-Za-z0-9._~:@+=-], and neither "." nor "..". The set excludes "/", "\",
// "%", "?", "#" and control characters, so a value cannot leave its path
// segment.
func ValidatePathParam(v string) error {
	if v == "" || len(v) > MaxPathParamLen || v == "." || v == ".." {
		return errors.New("empty, too long, or a dot segment")
	}
	for i := range len(v) {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("._~:@+=-", c) >= 0:
		default:
			return errors.New("contains a character that is not allowed")
		}
	}
	return nil
}

// request is a validated call, ready to be sent.
type request struct {
	method string
	path   string // path template filled, escaped, without the server prefix
	query  url.Values
	body   []byte
	// contentType of the body; empty means JSON.
	contentType string
	// class of the tool, checked against the mode before anything is sent.
	class  policy.Class
	stream bool
	// lines cuts a text answer to its last lines; zero means all of it.
	lines int
}

// buildRequest checks args against the tool and fills the request.
func buildRequest(tool tools.Tool, args map[string]any) (request, error) {
	op := tool.Op
	req := request{method: op.Method, query: url.Values{}, class: classOf(tool), stream: tool.Stream}
	known := map[string]bool{}
	pathValues := map[string]string{}
	if tool.Multipart {
		// The flat arguments of create_project become the body.
		for _, name := range []string{"name", "composeContent", "envContent", "tags"} {
			known[name] = true
		}
		op.Body = nil
	}
	if tool.NoBody {
		op.Body = nil
	}
	for _, p := range op.Parameters {
		if tool.Action != "" && p.In == "query" && p.Name == "action" {
			continue
		}
		known[p.Name] = true
		val, present := args[p.Name]
		if !present || val == nil {
			if p.Required {
				return req, argErr("missing required argument %q", p.Name)
			}
			continue
		}
		switch p.In {
		case "path":
			s, err := scalarString(val)
			if err != nil {
				return req, argErr("argument %q must be a string", p.Name)
			}
			if err := ValidatePathParam(s); err != nil {
				return req, argErr("argument %q is not a valid path value: %v", p.Name, err)
			}
			pathValues[p.Name] = s
		case "query":
			values, err := queryValues(p.Schema, val)
			if err != nil {
				return req, argErr("argument %q: %v", p.Name, err)
			}
			req.query[p.Name] = values
		}
	}
	for name := range args {
		if !known[name] && (name != "body" || op.Body == nil) {
			return req, argErr("unknown argument %q", name)
		}
	}

	if tool.Action != "" {
		req.query.Set("action", tool.Action)
	}

	if name := tool.ReservedParam(pathValues); name != "" {
		return req, argErr("argument %q is not a valid path value: it names another Arcane route", name)
	}
	path, err := fillPath(op.Path, pathValues)
	if err != nil {
		return req, err
	}
	req.path = path

	if tool.Multipart {
		req.body, req.contentType, err = projectBody(args)
		return req, err
	}

	if op.Body != nil {
		body, present := args["body"]
		if present && body != nil {
			obj, ok := body.(map[string]any)
			if !ok {
				return req, argErr("argument \"body\" must be an object")
			}
			// Without regard to case, which is stricter than needed on
			// purpose: Arcane v3.4.2 tells upper from lower case.
			for field, value := range obj {
				for _, banned := range tool.Forbidden {
					if strings.EqualFold(field, banned) {
						return req, argErr("body field %q is not allowed", banned)
					}
				}
				// Every spelling counts here too. What is blank is
				// decided as in Arcane.
				for _, name := range tool.NonBlank {
					text, isText := value.(string)
					if strings.EqualFold(field, name) && isText && strings.TrimSpace(text) == "" {
						return req, argErr("body field %q must not be empty", name)
					}
				}
			}
			data, err := json.Marshal(obj)
			if err != nil {
				return req, argErr("argument \"body\" is not valid JSON")
			}
			if len(data) > MaxBodyBytes {
				return req, argErr("argument \"body\" is larger than %d bytes", MaxBodyBytes)
			}
			req.body = data
		} else if op.Body.Required {
			return req, argErr("missing required argument \"body\"")
		}
	}
	return req, nil
}

// fillPath replaces every {name} of the template with the escaped value.
func fillPath(tmpl string, values map[string]string) (string, error) {
	var b strings.Builder
	rest := tmpl
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			b.WriteString(rest)
			return b.String(), nil
		}
		closing := strings.IndexByte(rest[open:], '}')
		if closing < 0 {
			return "", argErr("the operation path has an unclosed parameter")
		}
		name := rest[open+1 : open+closing]
		val, ok := values[name]
		if !ok {
			return "", argErr("missing required argument %q", name)
		}
		b.WriteString(rest[:open])
		b.WriteString(url.PathEscape(val))
		rest = rest[open+closing+1:]
	}
}

// scalarString renders a string or a whole number as text.
func scalarString(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1<<53 {
			return strconv.FormatInt(int64(t), 10), nil
		}
	}
	return "", errors.New("not a string")
}

// schemaTypes returns the JSON types a schema allows; "type" may be a string
// or, in OpenAPI 3.1, an array.
func schemaTypes(schema map[string]any) []string {
	switch t := schema["type"].(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// queryValues checks v against the schema and returns the values to send:
// one for a scalar, several (a repeated key) for an array.
func queryValues(schema map[string]any, v any) ([]string, error) {
	types := schemaTypes(schema)
	if list, isList := v.([]any); isList {
		if len(types) > 0 && !slices.Contains(types, "array") {
			return nil, errors.New("must not be an array")
		}
		items, _ := schema["items"].(map[string]any)
		out := make([]string, 0, len(list))
		for _, e := range list {
			s, err := scalarQuery(items, e)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		return out, nil
	}
	if slices.Contains(types, "array") && !slices.Contains(types, "string") {
		// A single value for an array parameter is one element.
		items, _ := schema["items"].(map[string]any)
		s, err := scalarQuery(items, v)
		return []string{s}, err
	}
	s, err := scalarQuery(schema, v)
	return []string{s}, err
}

func scalarQuery(schema map[string]any, v any) (string, error) {
	types := schemaTypes(schema)
	allowed := func(t string) bool { return len(types) == 0 || slices.Contains(types, t) }
	var s string
	switch t := v.(type) {
	case string:
		if !allowed("string") {
			return "", fmt.Errorf("must be of type %s", strings.Join(types, " or "))
		}
		s = t
	case bool:
		if !allowed("boolean") {
			return "", fmt.Errorf("must be of type %s", strings.Join(types, " or "))
		}
		s = strconv.FormatBool(t)
	case float64:
		switch {
		case math.IsNaN(t) || math.IsInf(t, 0):
			return "", errors.New("must be a finite number")
		case t == math.Trunc(t) && math.Abs(t) < 1<<53 && allowed("integer"):
			s = strconv.FormatInt(int64(t), 10)
		case allowed("number"):
			s = strconv.FormatFloat(t, 'f', -1, 64)
		default:
			return "", fmt.Errorf("must be of type %s", strings.Join(types, " or "))
		}
	default:
		return "", errors.New("must be a string, number or boolean")
	}
	if enum, ok := schema["enum"].([]any); ok && len(enum) > 0 {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == s {
				found = true
				break
			}
		}
		if !found {
			return "", errors.New("is not one of the allowed values")
		}
	}
	return s, nil
}
