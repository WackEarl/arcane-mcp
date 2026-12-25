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

// The words that make a name sensitive wherever they appear in it.
// "authorization" is separate: in YAML lines it is left to the Bearer and
// Basic rules.
const words = `password|passwd|secret|token|apikey|api_key|private_key|credential|requirepass`

var (
	anyWord  = regexp.MustCompile(`(?i)` + words + `|authorization`)
	yamlWord = regexp.MustCompile(`(?i)` + words)
	// pass, pwd and pw only as a whole segment of a name: DB_PASS and
	// smtp-pwd, but not BYPASS or PASSENGER.
	passSegment = regexp.MustCompile(`(?i)(^|[_.\-])(pass|pwd|pw)($|[_.\-])`)
	// _key, -key and .key at the end of a name: JWT_KEY, x-api-key.
	keySuffix = regexp.MustCompile(`(?i)[_.\-]key$`)

	// NAME= of an assignment: Docker Env entries, .env text, log lines,
	// --flag=value. The value is read separately, so that a harmless name
	// does not swallow a sensitive assignment inside its value.
	assignName = regexp.MustCompile(`[A-Za-z0-9_.\-]+=`)
	// A quoted string or everything up to the next whitespace.
	assignValue = regexp.MustCompile(`^("[^"]*"|'[^']*'|\S*)`)
	// NAME: value at the start of a line (YAML mappings, compose files).
	yamlLine = regexp.MustCompile(`(?m)^([ \t]*(?:-[ \t]+)?([A-Za-z0-9_.\-]+)[ \t]*:[ \t]*)(\S[^\r\n]*)$`)
	// scheme://user:password@host; the user may be empty.
	urlPassword = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^/?#\s:"'<>]*:)[^/?#\s"'<>]+@`)
	// --flag or -flag followed by blanks; the value is read separately.
	flagName  = regexp.MustCompile(`-{1,2}[A-Za-z][A-Za-z0-9_.\-]*[ \t]+`)
	flagValue = regexp.MustCompile(`^("[^"]*"|'[^']*'|[^\s"'\-]\S*)`)
	// A whole string that is a flag without a value (an argv element).
	bareFlag = regexp.MustCompile(`^-{1,2}[A-Za-z][A-Za-z0-9_.\-]*$`)

	bearer = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]+`)
	basic  = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}`)
)

// sensitiveName reports whether the value belonging to name is a secret.
// Leading dashes of a flag are not part of the name.
func sensitiveName(name string, word *regexp.Regexp) bool {
	name = strings.TrimLeft(name, "-")
	return word.MatchString(name) || passSegment.MatchString(name) || keySuffix.MatchString(name)
}

// maskAfter masks the value that follows each match of name in s, if keep
// accepts the match. value must be anchored at the start.
func maskAfter(s string, name, value *regexp.Regexp, keep func(start int, match string) bool) string {
	var b strings.Builder
	done := 0
	for _, m := range name.FindAllStringIndex(s, -1) {
		if m[0] < done || !keep(m[0], s[m[0]:m[1]]) {
			continue
		}
		v := value.FindString(s[m[1]:])
		if v == "" {
			continue
		}
		b.WriteString(s[done:m[1]])
		b.WriteString(Mask)
		done = m[1] + len(v)
	}
	if done == 0 {
		return s
	}
	b.WriteString(s[done:])
	return b.String()
}

func maskAssignments(s string) string {
	return maskAfter(s, assignName, assignValue, func(_ int, m string) bool {
		return sensitiveName(strings.TrimSuffix(m, "="), anyWord)
	})
}

func maskFlags(s string) string {
	return maskAfter(s, flagName, flagValue, func(start int, m string) bool {
		// A dash inside a word ("db-password is wrong") is not a flag.
		if start > 0 && !strings.ContainsRune(" \t\r\n\"'[(,;=", rune(s[start-1])) {
			return false
		}
		return sensitiveName(strings.TrimRight(m, " \t"), anyWord)
	})
}

func maskYAML(s string) string {
	return yamlLine.ReplaceAllStringFunc(s, func(line string) string {
		m := yamlLine.FindStringSubmatch(line)
		if !sensitiveName(m[2], yamlWord) {
			return line
		}
		return m[1] + Mask
	})
}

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
	s = urlPassword.ReplaceAllString(s, "${1}"+Mask+"@")
	s = maskAssignments(s)
	s = maskYAML(s)
	s = bearer.ReplaceAllString(s, "Bearer "+Mask)
	s = basic.ReplaceAllString(s, "Basic "+Mask)
	s = maskFlags(s)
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
			// The content of a .env file is the source of secrets itself.
			if strings.EqualFold(k, "envContent") && val != nil {
				t[k] = Mask
				continue
			}
			if _, isString := val.(string); isString && sensitiveName(k, anyWord) {
				t[k] = Mask
				continue
			}
			t[k] = r.value(val)
		}
		return t
	case []any:
		// An argv array keeps a flag and its value in two elements.
		secretNext := false
		for i, val := range t {
			s, isString := val.(string)
			if secretNext && isString && !strings.HasPrefix(s, "-") {
				t[i] = Mask
				secretNext = false
				continue
			}
			secretNext = isString && bareFlag.MatchString(s) && sensitiveName(s, anyWord)
			t[i] = r.value(val)
		}
		return t
	case string:
		return r.Text(t)
	default:
		return v
	}
}
