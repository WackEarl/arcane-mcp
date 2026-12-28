package upstream

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

const (
	// maxExecMessage bounds one WebSocket message, as in Arcane's own proxy.
	maxExecMessage = 16 << 20
	// maxHandshakeBody is less than the 1024 bytes that the WebSocket library
	// keeps of a refused handshake, so that a cut body is noticed.
	maxHandshakeBody = 1023
	// maxShellNotice bounds what is kept of the output before the command
	// starts; the echo of the longest input is about 40 KiB.
	maxShellNotice = 256 << 10
	// chunkBytes is how much of the command one input line carries. Every byte
	// becomes four characters, and a terminal drops what a line has beyond
	// 4096 bytes; the lines stay below 1024.
	chunkBytes = 240

	execRunningNote = "the time limit ended first; the command may still be running in the container"
	noShellHint     = "the image may have no /bin/sh"
)

// execResult is the answer of container_exec.
type execResult struct {
	Status    string `json:"status"` // done or running
	ExitCode  *int   `json:"exitCode,omitempty"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated,omitempty"`
	Note      string `json:"note,omitempty"`
}

func (r execResult) text() (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return "", callErr("cannot encode the answer")
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// execute runs container_exec. The switch and the mode are checked here again,
// and the path is a constant, whatever the tool table says.
//
// Arcane only offers an interactive shell on a terminal. The command goes in
// through its input, and two random markers show where the output begins and
// ends; see shellInput.
func (c *Client) execute(ctx context.Context, args map[string]any) (string, error) {
	if !c.exec || c.mode != policy.ReadWriteDelete {
		return "", callErr("%v", ErrExec)
	}
	rest, command, err := takeCommand(args)
	if err != nil {
		return "", err
	}
	req, err := buildRequest(tools.Tool{Name: tools.ExecName, Op: tools.ExecOperation()}, rest)
	if err != nil {
		return "", err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", callErr("cannot create a marker")
	}
	nonce := hex.EncodeToString(random[:])
	input := shellInput(command, nonce)

	ctx, cancel := context.WithTimeout(ctx, c.write)
	defer cancel()
	release, err := c.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()

	conn, err := c.dialTerminal(ctx, req.path)
	if err != nil {
		return "", err
	}
	// Arcane ends the shell when the connection closes.
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(maxExecMessage)

	// A failed write is no reason to stop: Arcane may have sent why it
	// closes the connection.
	sent := conn.Write(ctx, websocket.MessageBinary, []byte(input)) == nil
	out := newExecOutput(nonce, c.maxText)
	var readErr error
	for !out.done && readErr == nil {
		var data []byte
		if _, data, readErr = conn.Read(ctx); readErr == nil {
			out.add(data)
		}
	}
	return c.execAnswer(ctx, out, input, sent, readErr)
}

// execAnswer turns what came back into the answer. readErr is why reading
// ended before the end marker.
func (c *Client) execAnswer(ctx context.Context, out *execOutput, input string, sent bool, readErr error) (string, error) {
	text, truncated := out.text()
	res := execResult{Output: c.red.Text(text), Truncated: truncated}
	switch {
	case out.done:
		res.Status, res.ExitCode = "done", &out.code
		return res.text()
	case sent && errors.Is(ctx.Err(), context.DeadlineExceeded):
		res.Status, res.Note = "running", execRunningNote
		return res.text()
	case ctx.Err() != nil:
		return "", unreachable(ctx, false, "")
	case out.started:
		msg := "the connection ended before the command did, its exit code is unknown"
		if last := lastRunes(res.Output, maxErrorMessage); last != "" {
			msg += "; output so far: " + last
		}
		return "", &CallError{Msg: msg}
	}
	why := withoutEcho(clean(out.buf), input)
	if ce, ok := errors.AsType[websocket.CloseError](readErr); ok && why == "" {
		why = ce.Reason
	}
	msg := "the shell did not start in the container"
	if why != "" {
		msg += ": " + c.shorten(why)
	}
	return "", &CallError{Msg: msg + "; " + noShellHint}
}

// dialTerminal opens the terminal WebSocket. There is no Origin header, and
// the client follows no redirect, so the key stays with the manager.
func (c *Client) dialTerminal(ctx context.Context, path string) (*websocket.Conn, error) {
	conn, resp, err := websocket.Dial(ctx, c.base+c.prefix+path+"?cols=200&rows=50", &websocket.DialOptions{
		HTTPClient: c.http,
		HTTPHeader: http.Header{"X-Api-Key": {c.apiKey}, "User-Agent": {c.agent}},
	})
	if err == nil {
		return conn, nil
	}
	if resp != nil && errors.Is(err, websocket.ErrBadStatus) {
		defer resp.Body.Close()
		return nil, c.statusError(resp, maxHandshakeBody)
	}
	return nil, unreachable(ctx, false, "connection failed")
}

// takeCommand checks the argument "command" and removes it from the others.
func takeCommand(args map[string]any) (map[string]any, string, error) {
	val, present := args["command"]
	if !present || val == nil {
		return nil, "", argErr("missing required argument \"command\"")
	}
	command, ok := val.(string)
	switch {
	case !ok:
		return nil, "", argErr("argument \"command\" must be a string")
	case strings.TrimSpace(command) == "":
		return nil, "", argErr("argument \"command\" must not be blank")
	case len(command) > tools.MaxCommandBytes:
		return nil, "", argErr("argument \"command\" is longer than %d bytes", tools.MaxCommandBytes)
	case !utf8.ValidString(command) || strings.ContainsRune(command, 0):
		return nil, "", argErr("argument \"command\" must be valid UTF-8 without NUL")
	}
	rest := maps.Clone(args)
	delete(rest, "command")
	return rest, command, nil
}

// shellInput is what the shell reads. The command is put into the variable c
// as octal escapes, so none of its characters reaches the line editing of the
// shell or the terminal. It runs in a subshell without input, between two
// markers. The input has the markers in two parts, so the echo of the terminal
// never holds a whole one.
func shellInput(command, nonce string) string {
	var b strings.Builder
	b.WriteString("unset HISTFILE; PS1=; PS2=; c=\n")
	for command != "" {
		n := min(chunkBytes, len(command))
		for n < len(command) && !utf8.RuneStart(command[n]) {
			n--
		}
		// The x keeps line breaks at the end, which $(...) removes.
		b.WriteString("c=$c$(printf '")
		for i := range n {
			fmt.Fprintf(&b, `\%03o`, command[i])
		}
		b.WriteString("x'); c=${c%x}\n")
		command = command[n:]
	}
	fmt.Fprintf(&b, `printf '%%s%%s\n' AMB_ %[1]s; (TERM=dumb PAGER=cat; export TERM PAGER; eval "$c") </dev/null; printf '\n%%s%%s %%s\n' AME_ %[1]s "$?"; exit`+"\n", nonce)
	return b.String()
}

// execOutput finds the output of the command and its exit code in the output
// of the terminal. It keeps the end of the output only.
type execOutput struct {
	begin, end []byte
	limit      int // of the cleaned output
	keep       int // of the raw output

	buf     []byte
	scanned int  // up to where buf holds no end marker
	started bool // the begin marker was seen
	dropped bool // the beginning of the output is gone
	done    bool
	code    int
}

func newExecOutput(nonce string, limit int64) *execOutput {
	l := int(min(limit, 1<<30))
	// Cleaning at most halves plain text (\r\n becomes \n).
	return &execOutput{begin: []byte("AMB_" + nonce), end: []byte("AME_" + nonce + " "), limit: l, keep: 2*l + 256}
}

// add takes the next piece of output; a marker may be spread over several.
func (o *execOutput) add(p []byte) {
	o.buf = append(o.buf, p...)
	if !o.started {
		_, after, found := bytes.Cut(o.buf, o.begin)
		_, rest, line := bytes.Cut(after, []byte("\n"))
		if !found || !line {
			if len(o.buf) > 2*maxShellNotice {
				o.buf = append(o.buf[:0], o.buf[len(o.buf)-maxShellNotice:]...)
			}
			return
		}
		o.started = true
		o.buf = append(o.buf[:0], rest...)
	}
	if o.findEnd() {
		return
	}
	if len(o.buf) > 2*o.keep {
		o.buf = append(o.buf[:0], o.buf[len(o.buf)-o.keep:]...)
		o.dropped = true
	}
	// The marker and the digits after it are shorter than 64 bytes.
	o.scanned = max(0, len(o.buf)-64)
}

// findEnd looks for the line with the end marker and the exit code.
func (o *execOutput) findEnd() bool {
	i := bytes.Index(o.buf[o.scanned:], o.end)
	if i < 0 {
		return false
	}
	i += o.scanned
	digits, _, line := bytes.Cut(o.buf[i+len(o.end):], []byte("\n"))
	code, err := strconv.Atoi(string(bytes.TrimRight(digits, "\r")))
	if !line || err != nil {
		return false
	}
	o.done, o.code = true, code
	// The line break in front belongs to the marker.
	o.buf = bytes.TrimSuffix(bytes.TrimSuffix(o.buf[:i], []byte("\n")), []byte("\r"))
	return true
}

// text returns the cleaned output, at most limit bytes, and whether its
// beginning is missing. It starts with a whole line then.
func (o *execOutput) text() (string, bool) {
	if !o.started {
		return "", false
	}
	raw := o.buf
	if o.dropped {
		raw = afterNewline(raw)
	}
	out := clean(raw)
	if len(out) > o.limit {
		_, out, _ = strings.Cut(out[len(out)-o.limit-1:], "\n")
		return out, true
	}
	return out, o.dropped
}

// ansi matches the CSI and OSC sequences of a terminal.
var ansi = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)

// clean removes the terminal sequences and the line ends of the terminal.
func clean(raw []byte) string {
	return strings.ReplaceAll(string(ansi.ReplaceAll(raw, nil)), "\r\n", "\n")
}

// octals matches a piece of the encoded command.
var octals = regexp.MustCompile(`\\[0-7]{3}\\[0-7]{3}`)

// withoutEcho returns text without the lines that repeat the input: a prompt
// may stand in front of them, and a narrow terminal may break them.
func withoutEcho(text, input string) string {
	sentLines := strings.Split(strings.TrimSpace(input), "\n")
	var kept []string
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		echo := octals.MatchString(line) || strings.Contains(input, line)
		for _, s := range sentLines {
			echo = echo || strings.Contains(line, s)
		}
		if !echo {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// lastRunes returns the last n characters of s without blanks around it.
func lastRunes(s string, n int) string {
	runes := []rune(strings.TrimSpace(s))
	return string(runes[max(0, len(runes)-n):])
}
