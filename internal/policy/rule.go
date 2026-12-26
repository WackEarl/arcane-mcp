// Package policy decides which OpenAPI operations become MCP tools.
//
// A GET operation is exposed when it passes, in order: the hard exclusions
// that nothing can lift (streams, WebSockets, shells), the built-in default
// denials (lifted only by unsafe_allow), the allowlist, and finally the
// denylist, which always wins. Every other method is a tool only as a
// catalog entry that the mode allows; see DecideCatalog.
package policy

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// ErrInvalidRule marks a rule that cannot be parsed.
var ErrInvalidRule = errors.New("policy: invalid rule")

// Candidate is what rules are matched against: one operation.
type Candidate struct {
	// Tags are the tags of the operation.
	Tags []string
	// Tool is the tool name the operation would get.
	Tool string
	// Path is the spec path without the server path prefix.
	Path string
	// Method is the HTTP method, upper case.
	Method string
	// ResponseTypes are the media types of all documented responses.
	ResponseTypes []string
}

type term struct {
	kind    string // tag, tool, path or method
	pattern string
}

// Rule is a conjunction of terms ("tag:Containers&method:GET").
type Rule struct {
	text  string
	terms []term
}

// String returns the rule as written.
func (r Rule) String() string { return r.text }

var methodNames = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"PATCH": true, "DELETE": true, "OPTIONS": true, "TRACE": true,
}

// ParseRule parses one rule. Syntax: tag:<glob>, tool:<glob>, path:<glob> or
// method:<METHOD>, joined with "&" for AND. Globs follow path.Match; tag and
// tool comparison ignores case.
func ParseRule(s string) (Rule, error) {
	fail := func(why string) (Rule, error) {
		if why != "" {
			return Rule{}, fmt.Errorf("%w %s (%s)", ErrInvalidRule, s, why)
		}
		return Rule{}, fmt.Errorf("%w %s", ErrInvalidRule, s)
	}
	r := Rule{text: s}
	for part := range strings.SplitSeq(s, "&") {
		kind, pattern, ok := strings.Cut(part, ":")
		if !ok || pattern == "" {
			return fail("")
		}
		switch kind {
		case "tag", "tool":
			pattern = strings.ToLower(pattern)
		case "path":
			if !strings.HasPrefix(pattern, "/") {
				return fail("a path pattern starts with /")
			}
		case "method":
			pattern = strings.ToUpper(pattern)
			if !methodNames[pattern] {
				return fail("unknown method")
			}
		default:
			return fail("")
		}
		if _, err := path.Match(pattern, ""); err != nil {
			return fail("bad glob")
		}
		r.terms = append(r.terms, term{kind: kind, pattern: pattern})
	}
	return r, nil
}

// Matches reports whether every term of the rule matches c.
func (r Rule) Matches(c Candidate) bool {
	if len(r.terms) == 0 {
		return false
	}
	for _, t := range r.terms {
		if !t.matches(c) {
			return false
		}
	}
	return true
}

func (t term) matches(c Candidate) bool {
	switch t.kind {
	case "tag":
		for _, tag := range c.Tags {
			if globMatch(t.pattern, strings.ToLower(tag)) {
				return true
			}
		}
		return false
	case "tool":
		return globMatch(t.pattern, strings.ToLower(c.Tool))
	case "path":
		return globMatch(t.pattern, c.Path)
	case "method":
		return t.pattern == strings.ToUpper(c.Method)
	}
	return false
}

func globMatch(pattern, name string) bool {
	ok, err := path.Match(pattern, name)
	return err == nil && ok
}

func parseRules(texts []string) ([]Rule, error) {
	rules := make([]Rule, 0, len(texts))
	for _, s := range texts {
		r, err := ParseRule(s)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func anyMatches(rules []Rule, c Candidate) bool {
	for _, r := range rules {
		if r.Matches(c) {
			return true
		}
	}
	return false
}
