package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
)

// SpecPath is where the manager serves its OpenAPI document.
const SpecPath = "/api/openapi.json"

// ErrSpecUnavailable means the manager's spec could not be fetched within
// the wait time.
var ErrSpecUnavailable = errors.New("upstream: OpenAPI spec not available")

// SpecSource describes where and how long to fetch the spec.
type SpecSource struct {
	BaseURL string
	// APIKey is used only if the manager answers 401 or 403 without it.
	APIKey string
	CAPEM  []byte
	// Wait is how long to keep trying; Min/MaxBackoff bound the pause
	// between attempts (it doubles from Min up to Max).
	Wait       time.Duration
	MinBackoff time.Duration
	MaxBackoff time.Duration
	// AttemptTimeout bounds one request; zero means 15 seconds.
	AttemptTimeout time.Duration
	// OnRetry, if set, is called after a failed attempt with its reason.
	OnRetry func(reason string, next time.Duration)
}

// FetchSpec loads the OpenAPI document of the manager. It asks without the
// API key first and repeats with the key if the manager answers 401 or 403.
// The result says whether the key was needed. It retries until Wait is over.
func FetchSpec(ctx context.Context, src SpecSource) (*openapi.Document, bool, error) {
	hc, err := newHTTPClient(src.CAPEM)
	if err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(ctx, src.Wait)
	defer cancel()

	backoff := src.MinBackoff
	for {
		doc, usedKey, reason := src.attempt(ctx, hc)
		if reason == "" {
			return doc, usedKey, nil
		}
		if src.OnRetry != nil {
			src.OnRetry(reason, backoff)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, false, fmt.Errorf("%w after %s: %s", ErrSpecUnavailable, src.Wait, reason)
		case <-timer.C:
		}
		backoff = min(backoff*2, src.MaxBackoff)
	}
}

// attempt makes one try. A non-empty reason means failure.
func (src SpecSource) attempt(ctx context.Context, hc *http.Client) (*openapi.Document, bool, string) {
	timeout := src.AttemptTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	for _, withKey := range []bool{false, true} {
		doc, status, reason := src.get(ctx, hc, withKey, timeout)
		if reason != "" {
			return nil, false, reason
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			if withKey {
				return nil, false, fmt.Sprintf("HTTP %d even with the API key", status)
			}
			continue
		}
		return doc, withKey, ""
	}
	return nil, false, "no answer"
}

func (src SpecSource) get(ctx context.Context, hc *http.Client, withKey bool, timeout time.Duration) (*openapi.Document, int, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(src.BaseURL, "/")+SpecPath, nil)
	if err != nil {
		return nil, 0, "cannot build the request"
	}
	req.Header.Set("Accept", "application/json")
	if withKey {
		req.Header.Set("X-API-Key", src.APIKey)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, "Arcane unreachable"
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, resp.StatusCode, ""
	case resp.StatusCode != http.StatusOK:
		return nil, resp.StatusCode, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	doc, err := openapi.Load(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, "the answer is not an OpenAPI document"
	}
	return doc, resp.StatusCode, ""
}
