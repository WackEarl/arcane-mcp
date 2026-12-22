// Package redact masks secrets in responses and error messages.
//
// Redaction is best effort and not a security boundary: the boundary is the
// scoped API key that arcane-mcp uses towards Arcane. It catches what is
// easy to catch, so that a careless response does not carry a secret into a
// model's context.
package redact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Mask replaces every redacted value.
const Mask = "***"

// minSecretLen is the shortest loaded secret that is masked wherever it
// appears: a one-letter key would otherwise mask every letter of a response.
const minSecretLen = 4

const sensitive = `password|passwd|secret|token|apikey|api_key|private_key|credential|authorization`

var (
	keyNames = regexp.MustCompile(`(?i)` + sensitive)
	// NAME=VALUE where NAME contains a sensitive word: Docker Env entries,
	// .env text, log lines. The value is a quoted string or up to the next
	// whitespace.
	assignment = regexp.MustCompile(`(?i)([A-Za-z0-9_.\-]*(?:` + sensitive + `)[A-Za-z0-9_.\-]*)=("[^"]*"|'[^']*'|\S*)`)
	// NAME: value at the start of a line (YAML mappings, compose files).
	// "authorization" is left to the Bearer and Basic rules below.
	yamlAssignment = regexp.MustCompile(`(?im)^([ \t]*(?:-[ \t]+)?[A-Za-z0-9_.\-]*(?:password|passwd|secret|token|apikey|api_key|private_key|credential)[A-Za-z0-9_.\-]*[ \t]*:[ \t]*)(\S[^\r\n]*)$`)
	bearer         = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]+`)
	basic          = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}`)
)

// Redactor masks secrets. It is immutable and safe for concurrent use.
type Redactor struct {
	secrets  *strings.Replacer // nil if there is nothing to replace
	additive []*regexp.Regexp
}

// New returns a redactor for the loaded secrets (API key, tokens) and the
// extra patterns of the policy file.
func New(secrets []string, extra []*regexp.Regexp) *Redactor {
	var usable []string
	for _, s := range secrets {
		if len(s) >= minSecretLen && !slices.Contains(usable, s) {
			usable = append(usable, s)
		}
	}
	// Longest first: a secret that contains another is masked as a whole.
	slices.SortStableFunc(usable, func(a, b string) int { return len(b) - len(a) })
	r := &Redactor{additive: slices.Clone(extra)}
	if len(usable) > 0 {
		pairs := make([]string, 0, 2*len(usable))
		for _, s := range usable {
			pairs = append(pairs, s, Mask)
		}
		r.secrets = strings.NewReplacer(pairs...)
	}
	return r
}

// Text masks secrets in free text.
func (r *Redactor) Text(s string) string {
	if r.secrets != nil {
		s = r.secrets.Replace(s)
	}
	s = assignment.ReplaceAllString(s, "${1}="+Mask)
	s = yamlAssignment.ReplaceAllString(s, "${1}"+Mask)
	s = bearer.ReplaceAllString(s, "Bearer "+Mask)
	s = basic.ReplaceAllString(s, "Basic "+Mask)
	for _, re := range r.additive {
		s = re.ReplaceAllString(s, Mask)
	}
	return s
}

// JSON masks secrets in a JSON document and returns it in compact form. Text
// that is not valid JSON is treated as plain text.
func (r *Redactor) JSON(data []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return []byte(r.Text(string(data)))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r.value(v)); err != nil {
		return []byte(r.Text(string(data)))
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func (r *Redactor) value(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if _, isString := val.(string); isString && keyNames.MatchString(k) {
				t[k] = Mask
				continue
			}
			t[k] = r.value(val)
		}
		return t
	case []any:
		for i, val := range t {
			t[i] = r.value(val)
		}
		return t
	case string:
		return r.Text(t)
	default:
		return v
	}
}
