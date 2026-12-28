package app

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/coder/websocket"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestExecLogsNoCommandAndNoOutput runs container_exec with the debug log
// level, once with an exit code and once with a connection that breaks off.
// Neither the command nor its output nor the marker may be logged.
func TestExecLogsNoCommandAndNoOutput(t *testing.T) {
	t.Parallel()

	nonce := regexp.MustCompile(`AMB_ ([0-9a-f]{32})`)
	markers := make(chan string, 2)
	arcane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.CloseNow() }()
		conn.SetReadLimit(1 << 20)
		_, input, err := conn.Read(r.Context())
		m := nonce.FindSubmatch(input)
		if err != nil || m == nil {
			t.Errorf("input %q, %v", input, err)
			return
		}
		n := string(m[1])
		markers <- n
		out := string(input) + "AMB_" + n + "\r\ncanary-output\r\n"
		if strings.HasSuffix(r.URL.Path, "/whole/terminal") {
			out += "\r\nAME_" + n + " 3\r\n"
		}
		_ = conn.Write(r.Context(), websocket.MessageBinary, []byte(out))
		_ = conn.Close(websocket.StatusInternalError, "canary-reason")
	}))
	t.Cleanup(arcane.Close)

	addr, errOut, stop := startServe(t, serveEnv(t, map[string]string{
		"ARCANE_URL":            arcane.URL,
		"ARCANE_MCP_TOKEN_FILE": secretFile(t, canaryToken),
		"ARCANE_MCP_SPEC_FILE":  "../../testdata/openapi-v3.4.2.json.gz",
		"ARCANE_MCP_MODE":       "read-write-delete",
		"ARCANE_MCP_EXEC":       "true",
		"ARCANE_MCP_LOG_LEVEL":  "debug",
	}))
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: "http://" + addr + "/mcp", HTTPClient: &http.Client{Transport: canaryTransport{}},
		MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for container, want := range map[string]string{
		"whole":  `{"status":"done","exitCode":3,"output":"canary-output\n"}`,
		"broken": "its exit code is unknown; output so far: canary-output",
	} {
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "container_exec", Arguments: map[string]any{
			"id": "0", "containerId": container, "command": "echo canary-command",
		}})
		if err != nil {
			t.Fatal(err)
		}
		if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, want) || res.IsError != (container == "broken") {
			t.Errorf("%s: %s", container, text)
		}
	}
	_ = session.Close()
	if code := stop(); code != ExitOK {
		t.Errorf("exit = %d", code)
	}

	logs := errOut.String()
	for _, secret := range []string{"canary-", "AMB_", "AME_", <-markers, <-markers, `\\143\\141`} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds %q:\n%s", secret, logs)
		}
	}
	if strings.Count(logs, `"tool":"container_exec"`) != 2 || !strings.Contains(logs, `"exec":true`) {
		t.Errorf("log = %s", logs)
	}
}
