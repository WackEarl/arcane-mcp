package openapi

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
)

// MaxSpecBytes bounds the decompressed size of a document that is read.
const MaxSpecBytes = 64 << 20

// ErrInvalid marks a document that is not a usable OpenAPI 3.x document.
var ErrInvalid = errors.New("invalid OpenAPI document")

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// Document is the part of an OpenAPI document that arcane-mcp uses.
type Document struct {
	// OpenAPI is the value of the "openapi" field, e.g. "3.1.0".
	OpenAPI string
	// Version is info.version of the described API.
	Version string
	// BasePath is the path part of servers[0].url, without a trailing slash;
	// empty if the document names no server path.
	BasePath string
	// Operations are sorted by path, then method.
	Operations []Operation
}

// Operation is one path + method of the document.
type Operation struct {
	ID          string
	Method      string // upper case
	Path        string // as in the document, without BasePath
	Summary     string
	Description string
	Tags        []string
	Parameters  []Parameter // path and query parameters only
	// Body is the JSON request body, nil if the operation has none.
	Body *Body
	// OtherBody is true if the operation takes a request body that is not
	// JSON (multipart, octet-stream, ...).
	OtherBody bool
	// ResponseTypes lists the media types of all documented responses,
	// sorted and without duplicates.
	ResponseTypes []string
}

// Parameter is a path or query parameter.
type Parameter struct {
	Name     string
	In       string // "path" or "query"
	Required bool
	// Schema is the resolved JSON schema (never nil).
	Schema map[string]any
}

// Body is a JSON request body.
type Body struct {
	Required bool
	// Schema is the resolved JSON schema (never nil).
	Schema map[string]any
}

// Load reads a document from r. gzip input is detected by its magic bytes.
func Load(r io.Reader) (*Document, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSpecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("openapi: read: %w", err)
	}
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("openapi: gzip: %w", err)
		}
		data, err = io.ReadAll(io.LimitReader(zr, MaxSpecBytes+1))
		if err != nil {
			return nil, fmt.Errorf("openapi: gzip: %w", err)
		}
	}
	if len(data) > MaxSpecBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxSpecBytes)
	}
	return Parse(data)
}

// LoadFile reads a document from a file (JSON or gzip).
func LoadFile(path string) (*Document, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	defer f.Close()
	return Load(f)
}

// Parse reads a JSON document.
func Parse(data []byte) (*Document, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	version, _ := root["openapi"].(string)
	if !strings.HasPrefix(version, "3.") {
		return nil, fmt.Errorf("%w: openapi field is %q, want 3.x", ErrInvalid, version)
	}
	paths, ok := root["paths"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: no paths object", ErrInvalid)
	}

	doc := &Document{OpenAPI: version, BasePath: basePath(root)}
	if info, ok := root["info"].(map[string]any); ok {
		doc.Version, _ = info["version"].(string)
	}
	res := NewResolver(root)

	pathNames := make([]string, 0, len(paths))
	for p := range paths {
		pathNames = append(pathNames, p)
	}
	slices.Sort(pathNames)
	for _, p := range pathNames {
		item, ok := paths[p].(map[string]any)
		if !ok {
			continue
		}
		shared, _ := item["parameters"].([]any)
		for _, m := range methods {
			op, ok := item[m].(map[string]any)
			if !ok {
				continue
			}
			doc.Operations = append(doc.Operations, buildOperation(res, p, m, op, shared))
		}
	}
	return doc, nil
}

func basePath(root map[string]any) string {
	servers, _ := root["servers"].([]any)
	if len(servers) == 0 {
		return ""
	}
	first, _ := servers[0].(map[string]any)
	raw, _ := first["url"].(string)
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

func buildOperation(res *Resolver, path, method string, op map[string]any, shared []any) Operation {
	o := Operation{
		Method: strings.ToUpper(method),
		Path:   path,
	}
	o.ID, _ = op["operationId"].(string)
	o.Summary, _ = op["summary"].(string)
	o.Description, _ = op["description"].(string)
	if tags, ok := op["tags"].([]any); ok {
		for _, t := range tags {
			if s, ok := t.(string); ok {
				o.Tags = append(o.Tags, s)
			}
		}
	}

	// Operation parameters override path-level ones of the same name and place.
	own, _ := op["parameters"].([]any)
	for _, raw := range append(slices.Clone(shared), own...) {
		p, ok := parseParameter(res, raw)
		if !ok {
			continue
		}
		if i := slices.IndexFunc(o.Parameters, func(q Parameter) bool { return q.Name == p.Name && q.In == p.In }); i >= 0 {
			o.Parameters[i] = p
			continue
		}
		o.Parameters = append(o.Parameters, p)
	}

	if body, ok := res.Resolve(op["requestBody"]).(map[string]any); ok {
		o.Body, o.OtherBody = parseBody(body)
	}
	o.ResponseTypes = responseTypes(res, op["responses"])
	return o
}

func parseParameter(res *Resolver, raw any) (Parameter, bool) {
	m, ok := res.Resolve(raw).(map[string]any)
	if !ok {
		return Parameter{}, false
	}
	name, _ := m["name"].(string)
	in, _ := m["in"].(string)
	if name == "" || (in != "path" && in != "query") {
		return Parameter{}, false
	}
	required, _ := m["required"].(bool)
	schema, _ := m["schema"].(map[string]any)
	if schema == nil {
		schema = map[string]any{}
	}
	return Parameter{Name: name, In: in, Required: in == "path" || required, Schema: schema}, true
}

func parseBody(body map[string]any) (*Body, bool) {
	content, _ := body["content"].(map[string]any)
	if len(content) == 0 {
		return nil, false
	}
	names := make([]string, 0, len(content))
	for name := range content {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !isJSON(name) {
			continue
		}
		media, _ := content[name].(map[string]any)
		schema, _ := media["schema"].(map[string]any)
		if schema == nil {
			schema = map[string]any{}
		}
		required, _ := body["required"].(bool)
		return &Body{Required: required, Schema: schema}, false
	}
	return nil, true
}

func responseTypes(res *Resolver, raw any) []string {
	responses, _ := res.Resolve(raw).(map[string]any)
	seen := map[string]bool{}
	for _, r := range responses {
		rm, _ := r.(map[string]any)
		content, _ := rm["content"].(map[string]any)
		for name := range content {
			seen[strings.ToLower(strings.TrimSpace(strings.SplitN(name, ";", 2)[0]))] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func isJSON(mediaType string) bool {
	mt := strings.ToLower(strings.TrimSpace(strings.SplitN(mediaType, ";", 2)[0]))
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}
