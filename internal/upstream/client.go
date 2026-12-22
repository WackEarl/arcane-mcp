package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/redact"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// ErrReadOnly is returned by Do for any method other than GET and HEAD when
// the client is read-only. It is the second layer behind the tool table.
var ErrReadOnly = errors.New("read-only mode")

const (
	// maxErrorBody bounds what is read of a failing response.
	maxErrorBody = 64 << 10
	// maxErrorMessage is the longest error message passed on, in characters.
	maxErrorMessage = 500

	scopedKeyHint = "the Arcane API key lacks permission for this operation (scoped key)"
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
	// CAPEM adds CA certificates for an https manager.
	CAPEM []byte

	CallTimeout  time.Duration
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
	http    *http.Client
	agent   string
	sem     chan struct{}
	red     *redact.Redactor
	timeout time.Duration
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
		http:    hc,
		agent:   "arcane-mcp/" + o.Version,
		sem:     make(chan struct{}, inflight),
		red:     red,
		timeout: o.CallTimeout,
		maxJSON: o.MaxJSONBytes,
		maxText: o.MaxTextBytes,
	}, nil
}

// Call runs the operation of tool with args and returns the redacted answer
// text. Every error is a *ArgError or a *CallError whose message can be shown
// to the MCP client.
func (c *Client) Call(ctx context.Context, tool tools.Tool, args map[string]any) (string, error) {
	req, err := buildRequest(tool.Op, args)
	if err != nil {
		return "", err
	}
	return c.Do(ctx, req.method, req.path, req.query, req.body)
}

// Do sends one request. path is the escaped API path without the prefix.
// In read-only mode it refuses every method except GET and HEAD, whatever
// the tool table says.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body []byte) (string, error) {
	if c.mode != policy.ReadWrite && method != http.MethodGet && method != http.MethodHead {
		return "", callErr("%v", ErrReadOnly)
	}

	// The time spent waiting for a slot counts against the call's limit.
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return "", callErr("Arcane busy: %s", ctxReason(ctx))
	}

	raw := c.base + c.prefix + path
	if len(query) > 0 {
		raw += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	hreq, err := http.NewRequestWithContext(ctx, method, raw, rd)
	if err != nil {
		return "", callErr("cannot build the request")
	}
	hreq.Header.Set("X-API-Key", c.apiKey)
	hreq.Header.Set("Accept", "application/json, text/plain")
	hreq.Header.Set("User-Agent", c.agent)
	if body != nil {
		hreq.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(hreq)
	if err != nil {
		return "", callErr("Arcane unreachable: %s", ctxReasonOr(ctx, "connection failed"))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", c.statusError(resp)
	}
	return c.success(ctx, resp)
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

func mediaType(resp *http.Response) string {
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
}

func (c *Client) success(ctx context.Context, resp *http.Response) (string, error) {
	if resp.StatusCode == http.StatusNoContent {
		return "ok", nil
	}
	mt := mediaType(resp)
	switch {
	case mt == "" || mt == "application/json" || strings.HasSuffix(mt, "+json"):
		data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxJSON+1))
		if err != nil {
			return "", callErr("Arcane unreachable: %s", ctxReasonOr(ctx, "the response was cut off"))
		}
		if int64(len(data)) > c.maxJSON {
			return "", callErr("response too large, narrow the request (limit/start/filters)")
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return "ok", nil
		}
		return string(c.red.JSON(data)), nil
	case strings.HasPrefix(mt, "text/") || isTextDownload(resp, mt):
		tail, total, err := readTail(resp.Body, c.maxText)
		if err != nil {
			return "", callErr("Arcane unreachable: %s", ctxReasonOr(ctx, "the response was cut off"))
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

// statusError turns a non-2xx response into a call error.
func (c *Client) statusError(resp *http.Response) error {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	msg := errorMessage(data)
	msg = c.red.Text(msg)
	if utf8.RuneCountInString(msg) > maxErrorMessage {
		msg = string([]rune(msg)[:maxErrorMessage])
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
