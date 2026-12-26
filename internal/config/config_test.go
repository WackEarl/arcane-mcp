package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

const (
	tokenA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	tokenB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func fakeEnv(vars map[string]string, files map[string]string) Env {
	return Env{
		Lookup: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		ReadFile: func(p string) ([]byte, error) {
			if c, ok := files[p]; ok {
				return []byte(c), nil
			}
			return nil, os.ErrNotExist
		},
	}
}

func baseVars() map[string]string {
	return map[string]string{
		"ARCANE_URL":            "http://arcane:3552/",
		"ARCANE_API_KEY_FILE":   "/k",
		"ARCANE_MCP_TOKEN_FILE": "/t",
	}
}

func baseFiles() map[string]string {
	return map[string]string{"/k": "  key-value\n", "/t": "# rotation\n\n" + tokenA + "\n" + tokenB + "\n"}
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	c, err := Load(fakeEnv(baseVars(), baseFiles()))
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		URL: "http://arcane:3552", APIKey: "key-value", Tokens: []Secret{tokenA, tokenB},
		Listen: ":8080", Mode: policy.ReadOnly,
		SpecWait: 120 * time.Second, CallTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second,
		MaxJSONBytes: 262144, MaxTextBytes: 262144, MaxInflight: 8, LogLevel: slog.LevelInfo,
	}
	if diff := cmp.Diff(want, c, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Parallel()

	v := baseVars()
	v["ARCANE_MCP_LISTEN"] = "127.0.0.1:9000"
	v["ARCANE_MCP_MODE"] = "read-write"
	v["ARCANE_MCP_SPEC_WAIT"] = "5s"
	v["ARCANE_MCP_CALL_TIMEOUT"] = "2m"
	v["ARCANE_MCP_MAX_JSON_BYTES"] = "100"
	v["ARCANE_MCP_MAX_TEXT_BYTES"] = "200"
	v["ARCANE_MCP_MAX_INFLIGHT"] = "2"
	v["ARCANE_MCP_LOG_LEVEL"] = "debug"
	v["ARCANE_MCP_SPEC_FILE"] = "/s.json"
	v["ARCANE_MCP_POLICY_FILE"] = "/p.json"
	v["ARCANE_CA_FILE"] = "/ca"
	f := baseFiles()
	f["/ca"] = "PEM"
	c, err := Load(fakeEnv(v, f))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:9000" || c.Mode != policy.ReadWrite || c.SpecWait != 5*time.Second ||
		c.CallTimeout != 2*time.Minute || c.MaxJSONBytes != 100 || c.MaxTextBytes != 200 ||
		c.MaxInflight != 2 || c.LogLevel != slog.LevelDebug || c.SpecFile != "/s.json" ||
		c.PolicyFile != "/p.json" || string(c.CAPEM) != "PEM" {
		t.Errorf("config = %+v", c)
	}
}

func TestLoadPlaintextSecretIsRefused(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"ARCANE_API_KEY", "ARCANE_MCP_TOKEN"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := baseVars()
			v[name] = "canary-plain-value"
			_, err := Load(fakeEnv(v, baseFiles()))
			if !errors.Is(err, ErrPlaintextSecret) {
				t.Fatalf("err = %v, want ErrPlaintextSecret", err)
			}
			if !strings.Contains(err.Error(), "use "+name+"_FILE") {
				t.Errorf("message = %q", err)
			}
			if strings.Contains(err.Error(), "canary-plain-value") {
				t.Errorf("message leaks the value: %q", err)
			}
		})
	}
}

func TestLoadInvalid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		vars  map[string]string // set on top of baseVars; "-" removes
		files map[string]string // set on top of baseFiles
		want  string
	}{
		{"no url", map[string]string{"ARCANE_URL": "-"}, nil, "ARCANE_URL is required"},
		{"url scheme", map[string]string{"ARCANE_URL": "ftp://a"}, nil, "ARCANE_URL must be"},
		{"url credentials", map[string]string{"ARCANE_URL": "http://u:p@a"}, nil, "ARCANE_URL must be"},
		{"url query", map[string]string{"ARCANE_URL": "http://a?x=1"}, nil, "ARCANE_URL must be"},
		{"no key file var", map[string]string{"ARCANE_API_KEY_FILE": "-"}, nil, "ARCANE_API_KEY_FILE is required"},
		{"missing key file", map[string]string{"ARCANE_API_KEY_FILE": "/nope"}, nil, "ARCANE_API_KEY_FILE names a file that cannot be read"},
		{"empty key", nil, map[string]string{"/k": " \n"}, "ARCANE_API_KEY_FILE names an empty file"},
		{"key with blanks", nil, map[string]string{"/k": "a b"}, "single line"},
		{"no token file var", map[string]string{"ARCANE_MCP_TOKEN_FILE": "-"}, nil, "ARCANE_MCP_TOKEN_FILE is required"},
		{"short token", nil, map[string]string{"/t": "short\n"}, "shorter than 32"},
		{"second token short", nil, map[string]string{"/t": tokenA + "\nshort\n"}, "shorter than 32"},
		{"no token", nil, map[string]string{"/t": "# only a comment\n"}, "holds no token"},
		{"token with blank", nil, map[string]string{"/t": tokenA + " " + tokenB}, "token with blanks"},
		{"bad mode", map[string]string{"ARCANE_MCP_MODE": "rw"}, nil, "ARCANE_MCP_MODE"},
		{"bad duration", map[string]string{"ARCANE_MCP_CALL_TIMEOUT": "soon"}, nil, "ARCANE_MCP_CALL_TIMEOUT"},
		{"zero duration", map[string]string{"ARCANE_MCP_SPEC_WAIT": "0s"}, nil, "ARCANE_MCP_SPEC_WAIT"},
		{"bad size", map[string]string{"ARCANE_MCP_MAX_JSON_BYTES": "-1"}, nil, "ARCANE_MCP_MAX_JSON_BYTES"},
		{"bad inflight", map[string]string{"ARCANE_MCP_MAX_INFLIGHT": "x"}, nil, "ARCANE_MCP_MAX_INFLIGHT"},
		{"inflight zero", map[string]string{"ARCANE_MCP_MAX_INFLIGHT": "0"}, nil, "ARCANE_MCP_MAX_INFLIGHT"},
		{"inflight huge", map[string]string{"ARCANE_MCP_MAX_INFLIGHT": "9999999999"}, nil, "ARCANE_MCP_MAX_INFLIGHT"},
		{"bad level", map[string]string{"ARCANE_MCP_LOG_LEVEL": "loud"}, nil, "ARCANE_MCP_LOG_LEVEL"},
		{"bad listen", map[string]string{"ARCANE_MCP_LISTEN": "8080"}, nil, "ARCANE_MCP_LISTEN"},
		{"missing ca", map[string]string{"ARCANE_CA_FILE": "/nope"}, nil, "ARCANE_CA_FILE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, f := baseVars(), baseFiles()
			for k, val := range tt.vars {
				if val == "-" {
					delete(v, k)
				} else {
					v[k] = val
				}
			}
			maps.Copy(f, tt.files)
			_, err := Load(fakeEnv(v, f))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %q, want it to contain %q", err, tt.want)
			}
			for _, secret := range []string{"key-value", tokenA, tokenB, "short"} {
				if strings.Contains(err.Error(), secret) && secret != "short" {
					t.Errorf("error leaks %q: %v", secret, err)
				}
			}
		})
	}
}

func TestLoadReportsEveryProblem(t *testing.T) {
	t.Parallel()

	v := baseVars()
	v["ARCANE_MCP_MODE"] = "x"
	v["ARCANE_MCP_LOG_LEVEL"] = "y"
	_, err := Load(fakeEnv(v, baseFiles()))
	if err == nil || !strings.Contains(err.Error(), "ARCANE_MCP_MODE") || !strings.Contains(err.Error(), "ARCANE_MCP_LOG_LEVEL") {
		t.Errorf("err = %v", err)
	}
}

func TestSecretNeverPrints(t *testing.T) {
	t.Parallel()

	c, err := Load(fakeEnv(baseVars(), baseFiles()))
	if err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf("%v %+v %#v %s", c, c, c, c.APIKey)
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(&strings.Builder{}, nil))
	log.Info("x", "key", c.APIKey) // must not panic
	for _, s := range []string{out, string(j)} {
		for _, secret := range []string{"key-value", tokenA, tokenB} {
			if strings.Contains(s, secret) {
				t.Errorf("output leaks %q: %s", secret, s)
			}
		}
	}
	if c.APIKey.Reveal() != "key-value" {
		t.Error("Reveal does not return the value")
	}
}
