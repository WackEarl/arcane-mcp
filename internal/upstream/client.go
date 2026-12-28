package upstream

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/WackEarl/arcane-mcp/internal/catalog"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// The client refuses what the mode does not allow, whatever the tool table
// says: the second layer behind it.
var (
	// ErrReadOnly: any method other than GET and HEAD in read-only mode.
	ErrReadOnly = errors.New("read-only mode")
	// ErrMode: a delete tool below read-write-delete, or a writing request
	// that no catalog tool stands for.
	ErrMode = errors.New("the mode does not allow this operation")
	// ErrExec: container_exec without its switch or below read-write-delete.
	ErrExec = errors.New("container_exec is switched off")
)

const (
	// maxErrorBody bounds what is read of a failing response.
	maxErrorBody = 64 << 10
	// maxErrorMessage is the longest error message passed on, in characters.
	maxErrorMessage = 500

	scopedKeyHint = "the Arcane API key lacks permission for this operation (scoped key)"

	mayBeRunningHint = "the operation may still be running in Arcane; check its state before retrying"
)

// CallError is the failure of a tool call. Its message is meant for the MCP
// client: it is redacted and contains no secret and no argument value.
type CallError struct{ Msg string }

func (e *CallError) Error() string { return e.Msg }

func callErr(format string, a ...any) error { return &CallError{Msg: fmt.Sprintf(format, a...)} }

// Options configure a Client.
type Options struct {
	// BaseURL is the manager URL without path prefix, e.g. http://arcane:3552.
	BaseURL string
	// Prefix is the path prefix of the API ("/api"); see Prefix.
	Prefix string
	// APIKey is sent as X-API-Key. It is never logged or returned.
	APIKey string
	Mode   policy.Mode
	// Exec permits container_exec in the mode read-write-delete.
	Exec bool
	// CAPEM adds CA certificates for an https manager.
	CAPEM []byte

	CallTimeout time.Duration
	// WriteTimeout is the limit of a writing or deleting call; zero means
	// CallTimeout.
	WriteTimeout time.Duration
	MaxJSONBytes int64
	MaxTextBytes int64
	MaxInflight  int
	// Version is put in the User-Agent.
	Version  string
	Redactor *redact.Redactor
}

// Prefix returns the API path prefix: the server path of the spec, or /api.
func Prefix(specBasePath string) string {
	if specBasePath == "" || specBasePath == "/" {
		return "/api"
	}
	return specBasePath
}

// Client sends operations to Arcane. It is safe for concurrent use.
type Client struct {
	base    string // scheme://host, no trailing slash
	prefix  string
	apiKey  string
	mode    policy.Mode
	exec    bool
	http    *http.Client
	agent   string
	sem     chan struct{}
	red     *redact.Redactor
	timeout time.Duration
	write   time.Duration
	maxJSON int64
	maxText int64
}

// New creates a client.
func New(o Options) (*Client, error) {
	u, err := url.Parse(o.BaseURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("upstream: invalid base URL")
	}
	hc, err := newHTTPClient(o.CAPEM)
	if err != nil {
		return nil, err
	}
	inflight := max(o.MaxInflight, 1)
	red := o.Redactor
	if red == nil {
		red = redact.New(nil, nil)
	}
	return &Client{
		base:    strings.TrimRight(u.Scheme+"://"+u.Host+strings.TrimRight(u.Path, "/"), "/"),
		prefix:  strings.TrimRight(o.Prefix, "/"),
		apiKey:  o.APIKey,
		mode:    o.Mode,
		exec:    o.Exec,
		http:    hc,
		agent:   "arcane-mcp/" + o.Version,
		sem:     make(chan struct{}, inflight),
		red:     red,
		timeout: o.CallTimeout,
		write:   cmp.Or(o.WriteTimeout, o.CallTimeout),
		maxJSON: o.MaxJSONBytes,
		maxText: o.MaxTextBytes,
	}, nil
}

// Call runs the operation of tool with args and returns the redacted answer
// text. Every error is a *ArgError or a *CallError whose message can be shown
// to the MCP client.
func (c *Client) Call(ctx context.Context, tool tools.Tool, args map[string]any) (string, error) {
	if tool.Exec || tool.Name == tools.ExecName {
		return c.execute(ctx, args)
	}
	lines := 0
	if tool.Tail {
		var err error
		if args, lines, err = takeLines(args); err != nil {
			return "", err
		}
	}
	req, err := buildRequest(tool, args)
	if err != nil {
		return "", err
	}
	req.lines = lines
	return c.send(ctx, req)
}

// Do sends one read request. path is the escaped API path without the prefix.
// It refuses every method except GET and HEAD: writing goes through Call with
// a catalog tool.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body []byte) (string, error) {
	return c.send(ctx, request{method: method, path: path, query: query, body: body})
}

// classOf is the class of a tool. The catalog has the last word on its names,
// so that a wrong tool table cannot turn a delete tool into a writing one.
func classOf(tool tools.Tool) policy.Class {
	for _, e := range catalog.Entries() {
		if e.Name == tool.Name {
			return e.Class
		}
	}
	return tool.Class
}

// permit checks a request against the mode before anything is sent.
func (c *Client) permit(r request) error {
	read := r.method == http.MethodGet || r.method == http.MethodHead
	class := r.class
	if r.method == http.MethodDelete && class != policy.ClassRead {
		class = policy.ClassDelete
	}
	switch {
	case class == policy.ClassRead && read:
		return nil
	case class != policy.ClassRead && c.mode.Allows(class):
		return nil
	case c.mode != policy.ReadWrite && c.mode != policy.ReadWriteDelete:
		return ErrReadOnly
	}
	return ErrMode
}

func (c *Client) send(ctx context.Context, r request) (string, error) {
	if err := c.permit(r); err != nil {
		return "", callErr("%v", err)
	}

	timeout := c.timeout
	if r.class != policy.ClassRead {
		timeout = c.write
	}
	// The time spent waiting for a slot counts against the call's limit.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	release, err := c.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()

	raw := c.base + c.prefix + r.path
	if len(r.query) > 0 {
		raw += "?" + r.query.Encode()
	}
	var rd io.Reader
	if r.body != nil {
		rd = bytes.NewReader(r.body)
	}
	// Whether Arcane got the whole request: a stream that runs out of time
	// after that is still running there.
	var sent atomic.Bool
	trace := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) { sent.Store(info.Err == nil) },
	})
	hreq, err := http.NewRequestWithContext(trace, r.method, raw, rd)
	if err != nil {
		return "", callErr("cannot build the request")
	}
	hreq.Header.Set("X-API-Key", c.apiKey)
	accept := "application/json, text/plain"
	if r.stream {
		accept = jsonStream + ", " + accept
	}
	hreq.Header.Set("Accept", accept)
	hreq.Header.Set("User-Agent", c.agent)
	if r.body != nil {
		hreq.Header.Set("Content-Type", cmp.Or(r.contentType, "application/json"))
	}

	resp, err := c.http.Do(hreq)
	if err != nil {
		if r.stream && sent.Load() && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return stillRunning(streamResult{})
		}
		return "", unreachable(ctx, r.class != policy.ClassRead && sent.Load(), "connection failed")
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", c.statusError(resp, maxErrorBody)
	}
	if r.stream && mediaType(resp) == jsonStream {
		return c.readStream(ctx, resp.Body)
	}
	return c.success(ctx, r, resp)
}

// acquire waits for one of the slots of MaxInflight and returns the function
// that frees it.
func (c *Client) acquire(ctx context.Context) (func(), error) {
	select {
	case c.sem <- struct{}{}:
		return func() { <-c.sem }, nil
	case <-ctx.Done():
		return nil, callErr("Arcane busy: %s", ctxReason(ctx))
	}
}

func ctxReason(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	return "call canceled"
}

func ctxReasonOr(ctx context.Context, fallback string) string {
	if ctx.Err() != nil {
		return ctxReason(ctx)
	}
	return fallback
}

// unreachable is the error of a call that got no complete answer. changes
// says that Arcane received a writing or deleting call: when it runs out of
// time, the message warns that the operation may go on there.
func unreachable(ctx context.Context, changes bool, fallback string) error {
	reason := ctxReasonOr(ctx, fallback)
	if changes && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		reason += "; " + mayBeRunningHint
	}
	return callErr("Arcane unreachable: %s", reason)
}

func mediaType(resp *http.Response) string {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
}

func isJSONType(mt string) bool {
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func (c *Client) success(ctx context.Context, r request, resp *http.Response) (string, error) {
	if resp.StatusCode == http.StatusNoContent {
		return "ok", nil
	}
	mt := mediaType(resp)
	switch {
	case mt == "" || isJSONType(mt):
		data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxJSON+1))
		if err != nil {
			return "", unreachable(ctx, r.class != policy.ClassRead, "the response was cut off")
		}
		if int64(len(data)) > c.maxJSON {
			return "", callErr("response too large, narrow the request (limit/start/filters)")
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return "ok", nil
		}
		return string(c.red.JSON(data)), nil
	case strings.HasPrefix(mt, "text/") || isTextDownload(resp, mt):
		if r.lines > 0 {
			text, err := c.tailLines(resp.Body, r.lines, c.maxText)
			if err != nil {
				return "", unreachable(ctx, false, "the response was cut off")
			}
			return text, nil
		}
		tail, total, err := readTail(resp.Body, c.maxText)
		if err != nil {
			return "", unreachable(ctx, r.class != policy.ClassRead, "the response was cut off")
		}
		text := c.red.Text(string(tail))
		if total > int64(len(tail)) {
			text = fmt.Sprintf("[truncated: showing last %d of %d bytes]\n", len(tail), total) + text
		}
		return text, nil
	default:
		return "", callErr("binary download not supported (%s)", mt)
	}
}

// readTail reads r to its end and returns the last max bytes (without a
// leading partial UTF-8 character) and the number of bytes read in total.
func readTail(r io.Reader, limit int64) ([]byte, int64, error) {
	buf := make([]byte, 0, min(limit, 64<<10))
	chunk := make([]byte, 32<<10)
	var total int64
	for {
		n, err := r.Read(chunk)
		total += int64(n)
		buf = append(buf, chunk[:n]...)
		if int64(len(buf)) > 2*limit {
			buf = append(buf[:0], buf[int64(len(buf))-limit:]...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, fmt.Errorf("read response: %w", err)
		}
	}
	if int64(len(buf)) > limit {
		buf = buf[int64(len(buf))-limit:]
	}
	for len(buf) > 0 && !utf8.RuneStart(buf[0]) {
		buf = buf[1:]
	}
	return buf, total, nil
}

// shorten redacts an error message of Arcane and bounds its length.
func (c *Client) shorten(msg string) string {
	msg = c.red.Text(msg)
	if utf8.RuneCountInString(msg) > maxErrorMessage {
		msg = string([]rune(msg)[:maxErrorMessage])
	}
	return msg
}

// statusError turns a non-2xx response into a call error. Of a JSON body that
// was cut off only the status is passed on: it cannot be parsed, and as plain
// text the redaction would miss what it finds by the names of the fields. At
// most limit bytes of the body are read.
func (c *Client) statusError(resp *http.Response, limit int) error {
	// One byte more than allowed tells a cut body from one that just fits.
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	cut := err != nil || len(data) > limit
	data = data[:min(len(data), limit)]
	var msg string
	if !cut || !looksLikeJSON(resp, data) {
		msg = c.shorten(errorMessage(data))
	}
	text := fmt.Sprintf("Arcane HTTP %d", resp.StatusCode)
	if msg != "" {
		text += ": " + msg
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		text += "; " + scopedKeyHint
	}
	return &CallError{Msg: text}
}

// looksLikeJSON reports whether a body is JSON by its media type or by its
// first character.
func looksLikeJSON(resp *http.Response, data []byte) bool {
	if isJSONType(mediaType(resp)) {
		return true
	}
	data = bytes.TrimSpace(data)
	return len(data) > 0 && (data[0] == '{' || data[0] == '[')
}

// errorMessage extracts the message of an error body: the first of the
// fields error, message, detail, title, else the plain text.
func errorMessage(data []byte) string {
	var obj map[string]any
	if json.Unmarshal(data, &obj) == nil {
		for _, key := range []string{"error", "message", "detail", "title"} {
			switch v := obj[key].(type) {
			case string:
				if v != "" {
					return v
				}
			case map[string]any:
				if s, ok := v["message"].(string); ok && s != "" {
					return s
				}
			}
		}
		return ""
	}
	return strings.TrimSpace(string(data))
}

// newHTTPClient returns the client for Arcane: no redirects, so that Arcane
// cannot send the API key to another host, and an optional extra CA.
func newHTTPClient(caPEM []byte) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if len(caPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("upstream: the CA file holds no certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// isTextDownload reports whether an octet-stream answer is a text file: Arcane
// sends the container logs as application/octet-stream with a Content-
// Disposition file name ending in .log or .txt. Other octet-streams and
// archives stay binary.
func isTextDownload(resp *http.Response, mt string) bool {
	if mt != "application/octet-stream" {
		return false
	}
	_, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	if err != nil {
		return false
	}
	name := strings.ToLower(params["filename"])
	return strings.HasSuffix(name, ".log") || strings.HasSuffix(name, ".txt")
}
