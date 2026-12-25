package main

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/config"
)

func serveVars(t *testing.T, listen string, extra map[string]string) config.Env {
	t.Helper()
	vars := map[string]string{
		"ARCANE_URL":            "http://127.0.0.1:1",
		"ARCANE_API_KEY_FILE":   writeFile(t, "key", "key-0123456789\n"),
		"ARCANE_MCP_TOKEN_FILE": writeFile(t, "token", strings.Repeat("t", 32)+"\n"),
		"ARCANE_MCP_SPEC_FILE":  "../../testdata/openapi-v3.4.2.json.gz",
		"ARCANE_MCP_LISTEN":     listen,
	}
	maps.Copy(vars, extra)
	env := config.OSEnv()
	env.Lookup = func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
	return env
}

// Without --mode and ARCANE_MCP_MODE the service is read-only.
func TestModeDefaultReadOnly(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	env := serveVars(t, addr, nil)
	go func() { done <- run(ctx, env, []string{"serve"}, &out, &errOut) }()

	var body []byte
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		break
	}
	cancel()
	if code := <-done; code != exitOK {
		t.Errorf("exit = %d: %s", code, errOut.String())
	}
	if got, want := string(body), `{"status":"ok","tools":69,"mode":"read-only"}`; got != want {
		t.Errorf("healthz = %q, want %q", got, want)
	}
}

func TestModeInvalid(t *testing.T) {
	t.Parallel()

	const want = `policy: invalid mode "write" (want read-only, read-write or read-write-delete)`
	for name, tt := range map[string]struct {
		env  config.Env
		args []string
	}{
		"tools --mode": {config.OSEnv(), []string{"tools", "--spec-file", "../../testdata/openapi-v3.4.2.json.gz", "--mode", "write"}},
		"serve":        {serveVars(t, "127.0.0.1:0", map[string]string{"ARCANE_MCP_MODE": "write"}), []string{"serve"}},
	} {
		var out, errOut bytes.Buffer
		if code := run(t.Context(), tt.env, tt.args, &out, &errOut); code != exitUsage {
			t.Errorf("%s: exit = %d, want %d", name, code, exitUsage)
		}
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("%s: stderr = %q", name, errOut.String())
		}
	}
}
