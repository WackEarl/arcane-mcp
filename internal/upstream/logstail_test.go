package upstream

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// tailTool is container_logs_tail as the table of the real spec has it.
func tailTool(t *testing.T) tools.Tool {
	t.Helper()
	tool, ok := fixtureTable(t).Lookup(tools.LogsTailName)
	if !ok {
		t.Fatal("container_logs_tail is missing")
	}
	return tool
}

func logHandler(log string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=container-abc-logs.log")
		fmt.Fprint(w, log)
	}
}

func tailArgs(lines any) map[string]any {
	args := map[string]any{"id": "0", "containerId": "abc"}
	if lines != nil {
		args["lines"] = lines
	}
	return args
}

func TestLogsTail(t *testing.T) {
	t.Parallel()

	tool := tailTool(t)
	const indented = "2026-12-28T10:00:00Z   a:\n2026-12-28T10:00:01Z\t\tb\n    c\n"
	numbered := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "line %d\n", i+1)
		}
		return b.String()
	}
	for _, tt := range []struct {
		name, log string
		lines     any
		limit     int64 // zero: 1 KiB
		want      string
	}{
		{"fewer than asked", "a\nb\n", 3.0, 0, "a\nb\n"},
		{"exactly as asked", "a\nb\nc\n", 3.0, 0, "a\nb\nc\n"},
		{"more than asked", "a\nb\nc\nd\n", 3.0, 0, "b\nc\nd\n"},
		{"no final newline, fewer", "a\nb", 3.0, 0, "a\nb"},
		{"no final newline, exact", "a\nb\nc", 3.0, 0, "a\nb\nc"},
		{"no final newline, more", "a\nb\nc\nd", 3.0, 0, "b\nc\nd"},
		{"one line", "a\nb\n", 1.0, 0, "b\n"},
		{"blank lines count", "a\n\n\n", 2.0, 0, "\n\n"},
		{"empty log", "", 3.0, 0, ""},
		{"indentation and timestamps stay", indented, 3.0, 0, indented},
		{"default", numbered(201), nil, 1 << 20, strings.TrimPrefix(numbered(201), "line 1\n")},
		{"secrets are masked", "x\nDB_PASSWORD=hunter2 " + testKey + "\n", 1.0, 0, "DB_PASSWORD=*** ***\n"},
		{"byte limit cuts a line", "aa1\nbb2\ncc3\ndd4\nee5\nff6\n", 5.0, 10, "[truncated: showing last 8 of 24 bytes]\nee5\nff6\n"},
		{"byte limit at a line start", "aa1\nbb2\ncc3\ndd4\nee5\nff6\n", 5.0, 8, "[truncated: showing last 8 of 24 bytes]\nee5\nff6\n"},
		{"byte limit does not matter", "aa1\nbb2\ncc3\ndd4\nee5\nff6\n", 2.0, 10, "ee5\nff6\n"},
		{"byte limit equals the log", "aa1\nbb2\n", 5.0, 8, "aa1\nbb2\n"},
		{"one line over the limit", strings.Repeat("x", 50) + "\n", 5.0, 10, "[truncated: showing last 0 of 51 bytes]\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, policy.ReadOnly, logHandler(tt.log), func(o *Options) {
				if tt.limit > 0 {
					o.MaxTextBytes = tt.limit
				}
			})
			out, err := f.client.Call(t.Context(), tool, tailArgs(tt.lines))
			if err != nil || out != tt.want {
				t.Errorf("out = %q, err = %v, want %q", out, err, tt.want)
			}
			if r := f.last.Load(); r.URL.String() != "/api/agents/0/containers/abc/logs/download" {
				t.Errorf("request = %s, want no query", r.URL)
			}
		})
	}
}

// A log far above the limit is read to its end and keeps its last lines.
func TestLogsTailOfALargeLog(t *testing.T) {
	t.Parallel()

	tool := tailTool(t)
	f := newFake(t, policy.ReadOnly, logHandler(strings.Repeat("0123456789abcde\n", 1<<18)+"the end\n"), nil)
	out, err := f.client.Call(t.Context(), tool, tailArgs(2.0))
	if err != nil || out != "0123456789abcde\nthe end\n" {
		t.Errorf("out = %q, err = %v", out, err)
	}
}

func TestLogsTailRefusesBadLines(t *testing.T) {
	t.Parallel()

	tool := tailTool(t)
	f := newFake(t, policy.ReadOnly, logHandler("a\n"), nil)
	for _, lines := range []any{0.0, 5001.0, 1.5, "10", -1.0, true, []any{1.0}} {
		_, err := f.client.Call(t.Context(), tool, tailArgs(lines))
		if _, ok := errors.AsType[*ArgError](err); !ok {
			t.Errorf("lines %v: err = %v, want ArgError", lines, err)
		}
	}
	if n := f.requests.Load(); n != 0 {
		t.Errorf("%d requests reached Arcane, want 0", n)
	}
	if _, err := f.client.Call(t.Context(), tool, tailArgs(5000.0)); err != nil {
		t.Errorf("lines 5000: %v", err)
	}
}

// The download itself does not know the argument and keeps the whole log.
func TestLogDownloadUnchanged(t *testing.T) {
	t.Parallel()

	log := strings.Repeat("a\n", 300)
	f := newFake(t, policy.ReadOnly, logHandler(log), nil)
	download, _ := fixtureTable(t).Lookup("download_container_logs")
	if out, err := f.client.Call(t.Context(), download, tailArgs(nil)); err != nil || out != log {
		t.Errorf("out = %q, err = %v", out, err)
	}
	if _, err := f.client.Call(t.Context(), download, tailArgs(1.0)); err == nil {
		t.Error("download_container_logs accepted lines")
	}
}
