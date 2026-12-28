package upstream

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

var execTool = tools.Tool{Name: tools.ExecName, Op: tools.ExecOperation(), Class: policy.ClassDelete, Exec: true}

func execArgs(command any) map[string]any {
	return map[string]any{"id": "0", "containerId": "abc", "command": command}
}

// terminal is a fake Arcane with the terminal WebSocket.
type terminal struct {
	client   *Client
	requests atomic.Int64
	last     atomic.Pointer[http.Request]
	closed   chan struct{} // gets a value when a session is over
}

type session func(context.Context, *websocket.Conn)

// handler upgrades the request and runs the session. A nil session is for
// tests that must not get that far.
func (f *terminal) handler(t *testing.T, s session) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		f.last.Store(r)
		if s == nil {
			t.Error("unexpected request")
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		conn.SetReadLimit(1 << 20)
		s(r.Context(), conn)
		_ = conn.CloseNow()
		f.closed <- struct{}{}
	}
}

func (f *terminal) connect(t *testing.T, url string, mod func(*Options)) {
	t.Helper()
	opts := Options{
		BaseURL: url, Prefix: "/api", APIKey: testKey, Mode: policy.ReadWriteDelete, Exec: true,
		CallTimeout: time.Millisecond, WriteTimeout: 60 * time.Second,
		MaxJSONBytes: 1 << 10, MaxTextBytes: 10 << 10, MaxInflight: 4,
		Version: "test", Redactor: redact.New([]string{testKey}, nil),
	}
	if mod != nil {
		mod(&opts)
	}
	var err error
	if f.client, err = New(opts); err != nil {
		t.Fatal(err)
	}
}

func newTerminal(t *testing.T, s session, mod func(*Options)) *terminal {
	t.Helper()
	f := &terminal{closed: make(chan struct{}, 8)}
	srv := httptest.NewServer(f.handler(t, s))
	t.Cleanup(srv.Close)
	f.connect(t, srv.URL, mod)
	return f
}

func newTerminalTLS(t *testing.T, s session) *terminal {
	t.Helper()
	f := &terminal{closed: make(chan struct{}, 8)}
	srv := httptest.NewUnstartedServer(f.handler(t, s))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	f.connect(t, srv.URL, func(o *Options) { o.CAPEM = ca })
	return f
}

// ok runs a command that has to give an answer.
func (f *terminal) ok(t *testing.T, command string) string {
	t.Helper()
	out, err := f.client.Call(t.Context(), execTool, execArgs(command))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fails runs a command that has to end in a CallError and returns its text.
func (f *terminal) fails(t *testing.T) string {
	t.Helper()
	out, err := f.client.Call(t.Context(), execTool, execArgs("echo my-command"))
	if _, ok := errors.AsType[*CallError](err); !ok {
		t.Fatalf("out = %q, err = %v, want a CallError", out, err)
	}
	return err.Error()
}

func (f *terminal) waitClosed(t *testing.T) {
	t.Helper()
	select {
	case <-f.closed:
	case <-time.After(10 * time.Second):
		t.Error("the connection stayed open")
	}
}

func decodeExec(t *testing.T, text string) execResult {
	t.Helper()
	var res execResult
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	return res
}

var nonceOf = regexp.MustCompile(`AMB_ ([0-9a-f]{32});`)

// scripted reads the input and then sends the messages, in which N stands for
// the random part of the markers and ECHO for the input as a terminal shows
// it. It leaves the connection open until the client closes it, or closes it
// with the given code.
func scripted(t *testing.T, code websocket.StatusCode, reason string, messages ...string) session {
	t.Helper()
	return func(ctx context.Context, conn *websocket.Conn) {
		_, input, err := conn.Read(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		m := nonceOf.FindSubmatch(input)
		if m == nil {
			t.Errorf("no marker in %q", input)
			return
		}
		echo := strings.ReplaceAll(string(input), "\n", "\r\n")
		r := strings.NewReplacer("ECHO", echo, "_N", "_"+string(m[1]))
		for _, msg := range messages {
			if err := conn.Write(ctx, websocket.MessageBinary, []byte(r.Replace(msg))); err != nil {
				return
			}
		}
		if code != 0 {
			_ = conn.Close(code, reason)
			return
		}
		_, _, _ = conn.Read(ctx)
	}
}

func TestExecRequest(t *testing.T) {
	t.Parallel()

	f := newTerminal(t, scripted(t, 0, "", "ECHOAMB_N\r\nhi\r\n\r\nAME_N 0\r\n"), nil)
	if out := f.ok(t, "echo hi"); out != `{"status":"done","exitCode":0,"output":"hi\n"}` {
		t.Errorf("answer = %s", out)
	}
	r := f.last.Load()
	if r.URL.String() != "/api/agents/0/ws/containers/abc/terminal?cols=200&rows=50" {
		t.Errorf("request = %s", r.URL)
	}
	if _, origin := r.Header["Origin"]; origin || r.Header.Get("X-API-Key") != testKey || r.Header.Get("User-Agent") != "arcane-mcp/test" {
		t.Errorf("headers = %v", r.Header)
	}
	// The client does not wait for the server after the end marker.
	f.waitClosed(t)
}

func TestShellInput(t *testing.T) {
	t.Parallel()

	const nonce = "0123456789abcdef0123456789abcdef"
	for _, command := range []string{"a", strings.Repeat("x", 8192), strings.Repeat("€", 2730), "a" + strings.Repeat("😀", 2047), "!! 'secret-word'\n\t"} {
		input := shellInput(command, nonce)
		var decoded strings.Builder
		for line := range strings.Lines(input) {
			if len(line) > 1024 {
				t.Errorf("a line has %d bytes", len(line))
			}
			if m := regexp.MustCompile(`^c=\$c\$\(printf '((?:\\[0-7]{3})+)x'\); c=\$\{c%x\}\n$`).FindStringSubmatch(line); m != nil {
				var part []byte
				for o := range strings.SplitSeq(m[1][1:], `\`) {
					var b byte
					if _, err := fmt.Sscanf(o, "%o", &b); err != nil {
						t.Fatal(err)
					}
					part = append(part, b)
				}
				if strings.ToValidUTF8(string(part), "") != string(part) {
					t.Error("a line cuts a character")
				}
				decoded.Write(part)
			}
		}
		if decoded.String() != command {
			t.Errorf("the input holds %d bytes of %d", decoded.Len(), len(command))
		}
		if strings.Contains(input, "AMB_"+nonce) || strings.Contains(input, "AME_"+nonce) || strings.Contains(input, "secret-word") {
			t.Error("the input holds a whole marker or the plain command")
		}
	}
}

func TestExecOutput(t *testing.T) {
	t.Parallel()

	numbered := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "line %d\r\n", i+1)
		}
		return b.String()
	}
	for _, tt := range []struct {
		name     string
		limit    int64
		messages []string
		want     string
	}{
		{"markers over two messages", 100, []string{"ECHOAM", "B_N\r", "\nhi\r\n\r\nAM", "E_N ", "12", "\r\n"}, `{"status":"done","exitCode":12,"output":"hi\n"}`},
		{"sequence before the marker", 100, []string{"\x1b[?2004l\rAMB_N\r\nhi\r\n\r\nAME_N 0\r\n"}, `{"status":"done","exitCode":0,"output":"hi\n"}`},
		{"exactly the limit", 6, []string{"AMB_N\r\nab\r\ncd\r\n\r\nAME_N 0\r\n"}, `{"status":"done","exitCode":0,"output":"ab\ncd\n"}`},
		{"limit cuts a line", 5, []string{"AMB_N\r\nab\r\ncd\r\n\r\nAME_N 0\r\n"}, `{"status":"done","exitCode":0,"output":"cd\n","truncated":true}`},
		{"limit at a line start", 3, []string{"AMB_N\r\nab\r\ncd\r\n\r\nAME_N 0\r\n"}, `{"status":"done","exitCode":0,"output":"cd\n","truncated":true}`},
		{"far above the limit", 12, []string{"AMB_N\r\n" + numbered(5000), numbered(5000), "\r\nAME_N 9\r\n"}, `{"status":"done","exitCode":9,"output":"line 5000\n","truncated":true}`},
		{"secrets are masked", 100, []string{"AMB_N\r\nDB_PASSWORD=hunter2\r\n" + testKey + "\r\n\r\nAME_N 0\r\n"}, `{"status":"done","exitCode":0,"output":"DB_PASSWORD=***\n***\n"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newTerminal(t, scripted(t, 0, "", tt.messages...), func(o *Options) { o.MaxTextBytes = tt.limit })
			if out := f.ok(t, "x"); out != tt.want {
				t.Errorf("answer = %s, want %s", out, tt.want)
			}
		})
	}
}

func TestExecConnectionEnds(t *testing.T) {
	t.Parallel()

	const notStarted = "the shell did not start in the container"
	for _, tt := range []struct {
		name     string
		code     websocket.StatusCode
		reason   string
		messages []string
		want     string
	}{
		{
			"no shell", websocket.StatusNormalClosure, "shell exited",
			[]string{"ECHO", "OCI runtime exec failed: \"/bin/sh\": no such file, token=canary\r\n"},
			notStarted + `: OCI runtime exec failed: "/bin/sh": no such file, token=***; ` + noShellHint,
		},
		{"only the echo", websocket.StatusNormalClosure, "shell exited", []string{"$ ECHO"}, notStarted + ": shell exited; " + noShellHint},
		{"agent refuses", websocket.StatusBadGateway, "agent said no", nil, notStarted + ": agent said no; " + noShellHint},
		{"no reason at all", websocket.StatusNormalClosure, "", nil, notStarted + "; " + noShellHint},
		{
			"after the begin marker", websocket.StatusGoingAway, "server shutting down",
			[]string{"ECHOAMB_N\r\nhalf\r\nDB_PASSWORD=hunter2\r\n"},
			"the connection ended before the command did, its exit code is unknown; output so far: half\nDB_PASSWORD=***",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := newTerminal(t, scripted(t, tt.code, tt.reason, tt.messages...), nil).fails(t); got != tt.want {
				t.Errorf("error = %q\nwant    %q", got, tt.want)
			}
		})
	}

	// Arcane does not wait for the input when it cannot open the terminal.
	t.Run("stopped container", func(t *testing.T) {
		t.Parallel()
		f := newTerminal(t, func(ctx context.Context, conn *websocket.Conn) {
			_ = conn.Write(ctx, websocket.MessageText, []byte("container abc is not running\r\n"))
			_ = conn.Close(websocket.StatusInternalError, "container abc is not running")
		}, nil)
		if got := f.fails(t); got != notStarted+": container abc is not running; "+noShellHint {
			t.Errorf("error = %q", got)
		}
	})
}

func TestExecHandshakeRefused(t *testing.T) {
	t.Parallel()

	foreign := newFake(t, policy.ReadOnly, func(http.ResponseWriter, *http.Request) {}, nil)
	for _, tt := range []struct {
		name, body, want string
		status           int
	}{
		{"403", `{"success":false,"error":"permission denied: containers:exec"}`, "Arcane HTTP 403: permission denied: containers:exec; " + scopedKeyHint, http.StatusForbidden},
		{"401", `{"error":"bad key ` + testKey + `"}`, "Arcane HTTP 401: bad key ***; " + scopedKeyHint, http.StatusUnauthorized},
		{"404", ``, "Arcane HTTP 404", http.StatusNotFound},
		// The library keeps 1024 bytes; cut JSON cannot be redacted.
		{"cut JSON", `{"dbPassword":"canary","error":"` + strings.Repeat("x", 2000) + `"}`, "Arcane HTTP 500", http.StatusInternalServerError},
		{"redirect", ``, "Arcane HTTP 307", http.StatusTemporaryRedirect},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Location", foreign.client.base)
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			t.Cleanup(srv.Close)
			f := &terminal{}
			f.connect(t, srv.URL, nil)
			if got := f.fails(t); got != tt.want {
				t.Errorf("error = %q, want %q", got, tt.want)
			}
			if n := foreign.requests.Load(); n != 0 {
				t.Errorf("%d requests reached the other host", n)
			}
		})
	}

	t.Run("unreachable", func(t *testing.T) {
		t.Parallel()
		f := &terminal{}
		f.connect(t, "http://127.0.0.1:1", nil)
		if got := f.fails(t); got != "Arcane unreachable: connection failed" {
			t.Errorf("error = %q", got)
		}
	})
}

// The client refuses container_exec without its switch and below
// read-write-delete, also when the tool table is wrong.
func TestExecSwitchedOff(t *testing.T) {
	t.Parallel()

	disguised := execTool
	disguised.Exec, disguised.Class = false, policy.ClassRead
	for name, mod := range map[string]func(*Options){
		"switch off": func(o *Options) { o.Exec = false },
		"read-write": func(o *Options) { o.Mode = policy.ReadWrite },
		"read-only":  func(o *Options) { o.Mode = policy.ReadOnly },
	} {
		f := newTerminal(t, nil, mod)
		for _, tool := range []tools.Tool{execTool, disguised} {
			if _, err := f.client.Call(t.Context(), tool, execArgs("echo x")); err == nil || err.Error() != ErrExec.Error() {
				t.Errorf("%s: err = %v", name, err)
			}
		}
		if n := f.requests.Load(); n != 0 {
			t.Errorf("%s: %d requests", name, n)
		}
	}
}

func TestExecRefusesBadArguments(t *testing.T) {
	t.Parallel()

	f := newTerminal(t, nil, nil)
	with := func(key string, value any) map[string]any {
		args := execArgs("echo canary")
		if args[key] = value; value == nil {
			delete(args, key)
		}
		return args
	}
	for _, args := range []map[string]any{
		with("command", nil), with("command", ""), with("command", " \n\t"), with("command", 5.0),
		with("command", strings.Repeat("x", 8193)), with("command", "canary\x00"), with("command", "canary\xff"),
		with("id", nil), with("id", "../users"), with("containerId", nil), with("containerId", "a/b"),
		with("shell", "/bin/bash"), with("user", "root"),
	} {
		_, err := f.client.Call(t.Context(), execTool, args)
		if _, ok := errors.AsType[*ArgError](err); !ok || strings.Contains(err.Error(), "canary") {
			t.Errorf("%.60v: err = %v, want an ArgError without the value", args, err)
		}
	}
	if n := f.requests.Load(); n != 0 {
		t.Errorf("%d requests, want 0", n)
	}
}

// container_exec takes a slot of MaxInflight, and the wait counts.
func TestExecTakesASlot(t *testing.T) {
	t.Parallel()

	f := newTerminal(t, nil, func(o *Options) { o.MaxInflight, o.WriteTimeout = 1, 50*time.Millisecond })
	release, err := f.client.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if got := f.fails(t); got != "Arcane busy: timeout" {
		t.Errorf("error = %q", got)
	}
}

// Not parallel: it counts the goroutines of the process.
func TestExecLeavesNoGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()
	for _, s := range []session{
		scripted(t, 0, "", "AMB_N\r\n\r\nAME_N 0\r\n"),
		scripted(t, 0, "", "AMB_N\r\n"),
		scripted(t, websocket.StatusNormalClosure, ""),
	} {
		f := &terminal{closed: make(chan struct{}, 1)}
		srv := httptest.NewServer(f.handler(t, s))
		f.connect(t, srv.URL, func(o *Options) { o.WriteTimeout = 200 * time.Millisecond })
		_, _ = f.client.Call(t.Context(), execTool, execArgs("x"))
		f.waitClosed(t)
		srv.Close()
		f.client.http.CloseIdleConnections()
	}
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
		}
	}
}
