package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Mode is the operating mode of the server.
type Mode string

const (
	// ReadOnly exposes GET operations only (HEAD ones carry no body and have a
	// GET twin). It is the default.
	ReadOnly Mode = "read-only"
	// ReadWrite adds the writing tools of the catalog.
	ReadWrite Mode = "read-write"
	// ReadWriteDelete adds the deleting tools of the catalog.
	ReadWriteDelete Mode = "read-write-delete"
)

// Class says what a catalog tool does. Read tools have none.
type Class string

const (
	// ClassRead is the class of GET tools.
	ClassRead Class = ""
	// ClassWrite changes something and leaves no less than before.
	ClassWrite Class = "W"
	// ClassDelete leaves less resources or data than before.
	ClassDelete Class = "D"
)

// Allows reports whether the mode permits tools of the class.
func (m Mode) Allows(c Class) bool {
	switch c {
	case ClassRead:
		return true
	case ClassWrite:
		return m == ReadWrite || m == ReadWriteDelete
	case ClassDelete:
		return m == ReadWriteDelete
	}
	return false
}

// ErrExecMode means container_exec was switched on below read-write-delete.
var ErrExecMode = errors.New("container_exec needs the mode read-write-delete")

// ErrInvalidMode marks an unknown mode.
var ErrInvalidMode = errors.New("policy: invalid mode")

// ParseMode parses "read-only", "read-write" or "read-write-delete".
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ReadOnly, ReadWrite, ReadWriteDelete:
		return Mode(s), nil
	}
	return "", fmt.Errorf("%w %q (want read-only, read-write or read-write-delete)", ErrInvalidMode, s)
}

var hardExcludedSegments = []string{
	"ws", "websocket", "stream", "attach", "exec", "shell", "terminal", "console",
}

// HardExcludedSegments returns the path segments of streaming, WebSocket and
// shell endpoints. No setting makes an operation with such a segment a tool.
func HardExcludedSegments() []string { return slices.Clone(hardExcludedSegments) }

// EventStream is the media type of server-sent events. Operations that
// document it are never tools.
const EventStream = "text/event-stream"

var (
	defaultAllowTags = []string{
		"Containers", "Projects", "Images", "Volumes", "Networks", "Environments",
		"Events", "System", "Image Updates", "Vulnerabilities", "Activities",
		"Health", "Version",
	}
	defaultDenyTags = []string{
		"Users", "Roles", "API Keys", "Auth", "OIDC", "Passkeys", "MFA", "Settings",
		"System Backups", "S3 Destinations", "Federated Credentials", "Variables",
		"Container Registries", "Notifications", "Webhooks", "Customize",
		"Mobile Push", "Uploads", "Builds", "Project Workspace", "Volume Workspace",
		"Volume Backup", "Application Images", "Swarm", "GitOps Syncs", "Templates",
		"Diagnostics", "JobSchedules",
		// Found in the v3.4.2 spec (see SPEC.md): secrets or file access.
		"Project Backup", "Build Workspace", "Enrollment", "Git Repositories",
		// RBAC groups: write access to membership and roles.
		"Groups",
		// Precaution only, not present in v3.4.2.
		"Playwright",
	}
	defaultDenySegments = []string{
		"secrets", "secret", "env", "variables", "files", "file", "archive",
		"backup", "backups", "restore", "credentials", "keys", "tokens",
		// Found in the v3.4.2 spec (see SPEC.md): mTLS private keys and
		// bundles, deployment snippets with agent tokens, pairing, and
		// exports (image tarballs).
		"mtls", "deployment", "pair", "export",
	}
)

// DefaultAllowTags returns the tags of the built-in allowlist: what the
// read-only scoped key of the deployment can read. SPEC.md (Standard-Policy
// v1) gives the final list and the reasons.
func DefaultAllowTags() []string { return slices.Clone(defaultAllowTags) }

// DefaultDenyTags returns the tags that are denied even next to allowed
// ones, until unsafe_allow lifts the denial for single operations.
func DefaultDenyTags() []string { return slices.Clone(defaultDenyTags) }

// DefaultDenySegments returns the path segments with the same effect. A
// segment matches when it is equal, so "environments" is not "env".
func DefaultDenySegments() []string { return slices.Clone(defaultDenySegments) }

// File is the JSON policy file. Unknown fields are an error.
type File struct {
	Allow          []string `json:"allow"`
	Deny           []string `json:"deny"`
	UnsafeAllow    []string `json:"unsafe_allow"`
	RedactPatterns []string `json:"redact_patterns"`
}

// Policy is an immutable set of rules.
type Policy struct {
	mode        Mode
	allow       []Rule // empty: use the default allowlist
	deny        []Rule
	unsafeAllow []Rule
	redact      []*regexp.Regexp
	exec        bool
}

// New builds a policy from a mode and a (possibly zero) File.
func New(mode Mode, f File) (*Policy, error) {
	if _, err := ParseMode(string(mode)); err != nil {
		return nil, err
	}
	p := &Policy{mode: mode}
	var err error
	if p.allow, err = parseRules(f.Allow); err != nil {
		return nil, err
	}
	if p.deny, err = parseRules(f.Deny); err != nil {
		return nil, err
	}
	if p.unsafeAllow, err = parseRules(f.UnsafeAllow); err != nil {
		return nil, err
	}
	for _, expr := range f.RedactPatterns {
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("policy: invalid redact pattern %q: %w", expr, err)
		}
		p.redact = append(p.redact, re)
	}
	return p, nil
}

// Default returns the built-in policy for a mode.
func Default(mode Mode) (*Policy, error) { return New(mode, File{}) }

// WithExec returns a copy of the policy that offers container_exec, or
// ErrExecMode if the mode is not read-write-delete. This switch is the only
// way to that tool: no rule of the policy file can add it.
func (p *Policy) WithExec() (*Policy, error) {
	if p.mode != ReadWriteDelete {
		return nil, fmt.Errorf("policy: %w, not %s", ErrExecMode, p.mode)
	}
	out := *p
	out.exec = true
	return &out, nil
}

// Exec reports whether the policy offers container_exec.
func (p *Policy) Exec() bool { return p.exec }

// ParseFile reads a JSON policy file strictly.
func ParseFile(r io.Reader) (File, error) {
	data, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return File{}, fmt.Errorf("policy: read: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("policy: parse: %w", err)
	}
	if dec.More() {
		return File{}, errors.New("policy: parse: trailing data after the object")
	}
	return f, nil
}

// LoadFile reads a policy file from disk.
func LoadFile(path string) (File, error) {
	f, err := os.Open(path)
	if err != nil {
		return File{}, fmt.Errorf("policy: %w", err)
	}
	defer f.Close()
	return ParseFile(f)
}

// Mode returns the mode of the policy.
func (p *Policy) Mode() Mode { return p.mode }

// RedactPatterns returns the extra redaction patterns of the policy file.
func (p *Policy) RedactPatterns() []*regexp.Regexp { return slices.Clone(p.redact) }

// Decision is the outcome for one operation.
type Decision struct {
	Allowed bool
	// Reason names the first step that rejected the operation; empty if allowed.
	Reason string
}

// Decide evaluates the policy for an operation of the spec. Only GET
// operations pass: writing and deleting tools come from the catalog.
func (p *Policy) Decide(c Candidate) Decision {
	no := func(reason string) Decision { return Decision{Reason: reason} }

	if c.Method != http.MethodGet {
		if p.mode == ReadOnly {
			return no("read-only mode")
		}
		return no("writing operations come from the catalog only")
	}
	if reason := hardExclusion(c); reason != "" {
		return no(reason)
	}
	unsafe := anyMatches(p.unsafeAllow, c)
	if reason := defaultDenial(c); reason != "" && !unsafe {
		return no(reason)
	}
	if !p.allowed(c, unsafe) {
		return no("not allowed by any allow rule")
	}
	if anyMatches(p.deny, c) {
		return no("denied by a deny rule")
	}
	return Decision{Allowed: true}
}

// DecideCatalog evaluates the policy for a catalog tool, whose class the
// mode already allows. The hard exclusions, the default denials and the deny
// rules apply; allow and unsafe_allow have no say.
func (p *Policy) DecideCatalog(c Candidate) Decision {
	if reason := hardExclusion(c); reason != "" {
		return Decision{Reason: reason}
	}
	if reason := defaultDenial(c); reason != "" {
		return Decision{Reason: reason}
	}
	if anyMatches(p.deny, c) {
		return Decision{Reason: "denied by a deny rule"}
	}
	return Decision{Allowed: true}
}

// Denies reports whether a deny rule matches c.
func (p *Policy) Denies(c Candidate) bool { return anyMatches(p.deny, c) }

// allowed applies the allowlist. An operation released by unsafe_allow counts
// as allowed: otherwise unsafe_allow could never lift anything.
func (p *Policy) allowed(c Candidate, unsafe bool) bool {
	if unsafe {
		return true
	}
	if len(p.allow) > 0 {
		return anyMatches(p.allow, c)
	}
	for _, tag := range c.Tags {
		if containsFold(defaultAllowTags, tag) {
			return true
		}
	}
	return false
}

func hardExclusion(c Candidate) string {
	if slices.Contains(c.ResponseTypes, EventStream) {
		return "server-sent events are never tools"
	}
	for _, seg := range segments(c.Path) {
		if containsFold(hardExcludedSegments, seg) {
			return "streaming, WebSocket and shell endpoints are never tools"
		}
	}
	return ""
}

func defaultDenial(c Candidate) string {
	for _, tag := range c.Tags {
		if containsFold(defaultDenyTags, tag) {
			return "default denial of tag " + tag
		}
	}
	for _, seg := range segments(c.Path) {
		if containsFold(defaultDenySegments, seg) {
			return "default denial of path segment " + seg
		}
	}
	return ""
}

func segments(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
}

func containsFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(e string) bool { return strings.EqualFold(e, s) })
}
