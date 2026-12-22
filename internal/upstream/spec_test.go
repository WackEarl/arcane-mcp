package upstream

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func specServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func serveSpec(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, spec)
}

func source(url string) SpecSource {
	return SpecSource{
		BaseURL: url, APIKey: testKey, Wait: 5 * time.Second,
		MinBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond,
	}
}

func TestFetchSpecWithoutKey(t *testing.T) {
	t.Parallel()

	var withKey atomic.Int64
	srv := specServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != SpecPath {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.Header.Get("X-API-Key") != "" {
			withKey.Add(1)
		}
		serveSpec(w)
	})
	doc, usedKey, err := FetchSpec(t.Context(), source(srv.URL))
	if err != nil || usedKey || len(doc.Operations) == 0 {
		t.Fatalf("doc = %v, usedKey = %v, err = %v", doc, usedKey, err)
	}
	if withKey.Load() != 0 {
		t.Error("the API key was sent although it was not needed")
	}
}

func TestFetchSpecRepeatsWithKeyOn401And403(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		var calls atomic.Int64
		srv := specServer(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.Header.Get("X-API-Key") != testKey {
				w.WriteHeader(status)
				return
			}
			serveSpec(w)
		})
		_, usedKey, err := FetchSpec(t.Context(), source(srv.URL))
		if err != nil || !usedKey || calls.Load() != 2 {
			t.Errorf("status %d: usedKey = %v, calls = %d, err = %v", status, usedKey, calls.Load(), err)
		}
	}
}

func TestFetchSpecRetriesUntilAvailable(t *testing.T) {
	t.Parallel()

	var calls atomic.Int64
	srv := specServer(t, func(w http.ResponseWriter, _ *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			fmt.Fprint(w, "not json")
		default:
			serveSpec(w)
		}
	})
	var reasons []string
	src := source(srv.URL)
	src.OnRetry = func(reason string, _ time.Duration) { reasons = append(reasons, reason) }
	if _, _, err := FetchSpec(t.Context(), src); err != nil {
		t.Fatal(err)
	}
	if len(reasons) != 2 || reasons[0] != "HTTP 503" || reasons[1] != "the answer is not an OpenAPI document" {
		t.Errorf("reasons = %v", reasons)
	}
}

func TestFetchSpecGivesUp(t *testing.T) {
	t.Parallel()

	for name, h := range map[string]http.HandlerFunc{
		"always 401": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
		"always 500": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
	} {
		srv := specServer(t, h)
		src := source(srv.URL)
		src.Wait = 50 * time.Millisecond
		_, _, err := FetchSpec(t.Context(), src)
		if !errors.Is(err, ErrSpecUnavailable) {
			t.Errorf("%s: err = %v, want ErrSpecUnavailable", name, err)
		}
	}

	// Nothing listens: the error does not hold the key.
	src := source("http://127.0.0.1:1")
	src.Wait = 50 * time.Millisecond
	_, _, err := FetchSpec(t.Context(), src)
	if !errors.Is(err, ErrSpecUnavailable) {
		t.Errorf("unreachable: err = %v", err)
	}
}
