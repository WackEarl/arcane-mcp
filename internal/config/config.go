// Package config reads the configuration of arcane-mcp from environment
// variables. Secrets (the Arcane API key and the Bearer tokens) are accepted
// only as files, never as plain variables, so that no secret ends up in a
// container configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// MinTokenLen is the shortest Bearer token that is accepted.
const MinTokenLen = 32

// Bounds of ARCANE_MCP_WRITE_TIMEOUT.
const (
	minWriteTimeout = time.Second
	maxWriteTimeout = 10 * time.Minute
)

// maxInflightLimit bounds ARCANE_MCP_MAX_INFLIGHT.
const maxInflightLimit = 1024

var (
	// ErrPlaintextSecret means a secret was given as a plain variable.
	ErrPlaintextSecret = errors.New("config: plain-text secret")
	// ErrInvalid means a variable or a secret file has a bad value.
	ErrInvalid = errors.New("config: invalid")
)

// Secret is a value that never prints itself.
type Secret string

// String returns a mask.
func (Secret) String() string { return "***" }

// GoString returns a mask, so that %#v does not print the value either.
func (Secret) GoString() string { return "***" }

// LogValue masks the secret in structured logs.
func (Secret) LogValue() slog.Value { return slog.StringValue("***") }

// MarshalText masks the secret in JSON and other text encodings.
func (Secret) MarshalText() ([]byte, error) { return []byte("***"), nil }

// Reveal returns the value. Use it only where the secret is sent or compared.
func (s Secret) Reveal() string { return string(s) }

// Config is the validated configuration.
type Config struct {
	// URL is the base URL of the Arcane manager without a trailing slash.
	URL string
	// APIKey is sent as X-API-Key to Arcane.
	APIKey Secret
	// Tokens are the Bearer tokens MCP clients may use.
	Tokens []Secret

	Listen string
	Mode   policy.Mode
	// Exec offers container_exec; it needs the mode read-write-delete.
	Exec       bool
	PolicyFile string
	SpecFile   string

	SpecWait    time.Duration
	CallTimeout time.Duration
	// WriteTimeout is the limit of one call of a writing or deleting tool.
	WriteTimeout time.Duration
	MaxJSONBytes int64
	MaxTextBytes int64
	MaxInflight  int

	LogLevel slog.Level
	// CAPEM is the additional CA certificate bundle for an https manager.
	CAPEM []byte
}

// Env is how the loader reads its inputs; tests replace it.
type Env struct {
	// Lookup reads an environment variable.
	Lookup func(string) (string, bool)
	// ReadFile reads a file.
	ReadFile func(string) ([]byte, error)
}

// OSEnv reads the real environment and file system.
func OSEnv() Env { return Env{Lookup: os.LookupEnv, ReadFile: os.ReadFile} }

// Load reads and validates the configuration. Errors never contain a secret.
func Load(env Env) (*Config, error) {
	l := loader{env: env}
	for _, name := range []string{"ARCANE_API_KEY", "ARCANE_MCP_TOKEN"} {
		if _, set := env.Lookup(name); set {
			return nil, fmt.Errorf("%w: %s is set, use %s_FILE", ErrPlaintextSecret, name, name)
		}
	}

	c := &Config{
		Listen:       l.str("ARCANE_MCP_LISTEN", ":8080"),
		PolicyFile:   l.str("ARCANE_MCP_POLICY_FILE", ""),
		SpecFile:     l.str("ARCANE_MCP_SPEC_FILE", ""),
		SpecWait:     l.duration("ARCANE_MCP_SPEC_WAIT", 120*time.Second),
		CallTimeout:  l.duration("ARCANE_MCP_CALL_TIMEOUT", 30*time.Second),
		WriteTimeout: l.duration("ARCANE_MCP_WRITE_TIMEOUT", 90*time.Second),
		MaxJSONBytes: l.size("ARCANE_MCP_MAX_JSON_BYTES", 262144),
		MaxTextBytes: l.size("ARCANE_MCP_MAX_TEXT_BYTES", 262144),
		MaxInflight:  l.count("ARCANE_MCP_MAX_INFLIGHT", 8, maxInflightLimit),
	}
	c.URL = l.baseURL("ARCANE_URL")

	mode, err := policy.ParseMode(l.str("ARCANE_MCP_MODE", string(policy.ReadOnly)))
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%w: ARCANE_MCP_MODE: %w", ErrInvalid, err))
	}
	c.Mode = mode
	c.Exec = l.boolean("ARCANE_MCP_EXEC")
	if c.Exec && err == nil && mode != policy.ReadWriteDelete {
		l.errs = append(l.errs, fmt.Errorf("%w: ARCANE_MCP_EXEC=true: %w, but ARCANE_MCP_MODE is %s", ErrInvalid, policy.ErrExecMode, mode))
	}
	if c.WriteTimeout < minWriteTimeout || c.WriteTimeout > maxWriteTimeout {
		l.fail("ARCANE_MCP_WRITE_TIMEOUT", "must be between 1s and 10m")
	}

	if err := c.LogLevel.UnmarshalText([]byte(l.str("ARCANE_MCP_LOG_LEVEL", "info"))); err != nil {
		l.fail("ARCANE_MCP_LOG_LEVEL", "must be debug, info, warn or error")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		l.fail("ARCANE_MCP_LISTEN", "must be host:port or :port")
	}

	if key, ok := l.secretFile("ARCANE_API_KEY_FILE"); ok {
		c.APIKey = Secret(oneLine(key, &l, "ARCANE_API_KEY_FILE"))
	}
	if data, ok := l.secretFile("ARCANE_MCP_TOKEN_FILE"); ok {
		c.Tokens = l.tokens(data)
	}
	if path := l.str("ARCANE_CA_FILE", ""); path != "" {
		if c.CAPEM, err = env.ReadFile(path); err != nil {
			l.fail("ARCANE_CA_FILE", "cannot be read")
		}
	}

	if err := l.err(); err != nil {
		return nil, err
	}
	return c, nil
}

// loader collects every problem instead of stopping at the first.
type loader struct {
	env  Env
	errs []error
}

func (l *loader) fail(name, why string) {
	l.errs = append(l.errs, fmt.Errorf("%w: %s %s", ErrInvalid, name, why))
}

func (l *loader) err() error { return errors.Join(l.errs...) }

func (l *loader) str(name, def string) string {
	if v, ok := l.env.Lookup(name); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func (l *loader) duration(name string, def time.Duration) time.Duration {
	raw := l.str(name, "")
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		l.fail(name, "must be a positive duration such as 30s")
		return def
	}
	return d
}

func (l *loader) size(name string, def int64) int64 {
	raw := l.str(name, "")
	if raw == "" {
		return def
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		l.fail(name, "must be a positive integer")
		return def
	}
	return n
}

// boolean reads "true" or "false"; without the variable it is false.
func (l *loader) boolean(name string) bool {
	raw := l.str(name, "false")
	if raw != "true" && raw != "false" {
		l.fail(name, "must be true or false")
	}
	return raw == "true"
}

// count reads a small positive integer: 1 to limit.
func (l *loader) count(name string, def, limit int) int {
	raw := l.str(name, "")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > limit {
		l.fail(name, fmt.Sprintf("must be an integer from 1 to %d", limit))
		return def
	}
	return n
}

func (l *loader) baseURL(name string) string {
	raw := l.str(name, "")
	if raw == "" {
		l.fail(name, "is required")
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		l.fail(name, "must be an http(s) URL without credentials, query or fragment")
		return ""
	}
	return strings.TrimRight(u.String(), "/")
}

// secretFile reads the file named by the variable name. A missing variable
// or an unreadable or empty file is an error; the message names the
// variable, never the content.
func (l *loader) secretFile(name string) ([]byte, bool) {
	path := l.str(name, "")
	if path == "" {
		l.fail(name, "is required")
		return nil, false
	}
	data, err := l.env.ReadFile(path)
	if err != nil {
		l.fail(name, "names a file that cannot be read")
		return nil, false
	}
	return data, true
}

func oneLine(data []byte, l *loader, name string) string {
	s := strings.TrimSpace(string(data))
	switch {
	case s == "":
		l.fail(name, "names an empty file")
	case strings.ContainsAny(s, " \t\r\n"):
		l.fail(name, "must hold a single line without blanks")
	}
	return s
}

func (l *loader) tokens(data []byte) []Secret {
	var out []Secret
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		s := strings.TrimSpace(string(line))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if len(s) < MinTokenLen {
			l.fail("ARCANE_MCP_TOKEN_FILE", fmt.Sprintf("has a token shorter than %d characters", MinTokenLen))
			continue
		}
		if strings.ContainsAny(s, " \t") {
			l.fail("ARCANE_MCP_TOKEN_FILE", "has a token with blanks")
			continue
		}
		out = append(out, Secret(s))
	}
	if len(out) == 0 && len(l.errs) == 0 {
		l.fail("ARCANE_MCP_TOKEN_FILE", "holds no token")
	}
	return out
}
