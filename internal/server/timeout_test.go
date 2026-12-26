package server

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// slowCaller answers after delay unless its context ends first.
type slowCaller struct {
	delay    time.Duration
	canceled chan error
}

func (c slowCaller) Call(ctx context.Context, _ tools.Tool, _ map[string]any) (string, error) {
	select {
	case <-time.After(c.delay):
		c.canceled <- ctx.Err()
		return "finished", nil
	case <-ctx.Done():
		c.canceled <- ctx.Err()
		return "canceled", nil
	}
}

// A writing call may run longer than the read timeout of the HTTP server and
// than the limit of a read call. This goes through Serve on a real listener,
// where the deadlines of net/http apply.
func TestServeLongWriteCallOutlivesReadTimeout(t *testing.T) {
	t.Parallel()

	doc, err := openapi.LoadFile("../../testdata/openapi-v3.4.2.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Default(policy.ReadWrite)
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := tools.Build(doc, pol)
	if err != nil {
		t.Fatal(err)
	}
	caller := slowCaller{delay: 1500 * time.Millisecond, canceled: make(chan error, 1)}
	srv, err := New(Options{
		Table: tbl, Caller: caller, Tokens: []string{canaryToken}, Mode: policy.ReadWrite,
		CallTimeout: 200 * time.Millisecond, WriteCallTimeout: 5 * time.Second,
		ReadTimeout: 300 * time.Millisecond, Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             "http://" + ln.Addr().String() + "/mcp",
		HTTPClient:           &http.Client{Transport: bearerTransport{canaryToken}},
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "restart_container", Arguments: map[string]any{"id": "0", "containerId": "c1"}})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; text != "finished" {
		t.Errorf("answer = %q, want the full answer", text)
	}
	if err := <-caller.canceled; err != nil {
		t.Errorf("the request context ended: %v", err)
	}
}

func TestWriteTimeout(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ call, write, want time.Duration }{
		{30 * time.Second, 90 * time.Second, 100 * time.Second},
		{120 * time.Second, 90 * time.Second, 130 * time.Second},
	} {
		if got := writeTimeout(tt.call, tt.write); got != tt.want {
			t.Errorf("writeTimeout(%s, %s) = %s, want %s", tt.call, tt.write, got, tt.want)
		}
	}
}
