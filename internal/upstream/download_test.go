package upstream

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/WackEarl/arcane-mcp/internal/policy"
)

// Arcane v3.4.2 sends the container logs as application/octet-stream with a
// .log file name (handlerutil.DownloadResponse); they are text.
func TestLogDownloadOctetStreamWithLogFilename(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		disposition string
		wantText    bool
	}{
		{"log file", `attachment; filename=container-abc-logs.log`, true},
		{"quoted log file", `attachment; filename="container-abc-logs.log"`, true},
		{"txt file", `attachment; filename=x.TXT`, true},
		{"archive", `attachment; filename=backup.tar`, false},
		{"no disposition", ``, false},
		{"unparsable disposition", `;;;`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, policy.ReadOnly, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/octet-stream")
				if tt.disposition != "" {
					w.Header().Set("Content-Disposition", tt.disposition)
				}
				fmt.Fprint(w, "hello-arcane-log\n")
			}, nil)
			out, err := f.client.Call(t.Context(), f.tool(t, "container_logs_download"), map[string]any{"id": "0", "cid": "abc"})
			if tt.wantText {
				if err != nil || !strings.Contains(out, "hello-arcane-log") {
					t.Errorf("out = %q, err = %v", out, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "binary download not supported") {
				t.Errorf("out = %q, err = %v", out, err)
			}
		})
	}
}
