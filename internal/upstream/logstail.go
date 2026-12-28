package upstream

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"math"

	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// takeLines removes "lines" from the arguments of container_logs_tail, which
// is for arcane-mcp and not for Arcane, and returns its value.
func takeLines(args map[string]any) (map[string]any, int, error) {
	rest := maps.Clone(args)
	delete(rest, "lines")
	val := args["lines"]
	if val == nil {
		return rest, tools.DefaultTailLines, nil
	}
	n, ok := val.(float64)
	if !ok || n != math.Trunc(n) || n < 1 || n > tools.MaxTailLines {
		return nil, 0, argErr("argument \"lines\" must be an integer from 1 to %d", tools.MaxTailLines)
	}
	return rest, int(n), nil
}

// tailLines reads r to its end and returns the last lines of it, at most limit
// bytes. If the limit cuts them short, a first line that is not whole is left
// out, and a message in front says how much is shown.
func (c *Client) tailLines(r io.Reader, lines int, limit int64) (string, error) {
	// One byte more than the limit shows whether the kept part starts at the
	// beginning of a line.
	buf, total, err := readTail(r, limit+1)
	if err != nil {
		return "", err
	}
	cut := total > limit
	if cut {
		buf = afterNewline(buf)
	}
	buf, whole := lastLines(buf, lines)
	text := c.red.Text(string(buf))
	if cut && !whole {
		text = fmt.Sprintf("[truncated: showing last %d of %d bytes]\n", len(buf), total) + text
	}
	return text, nil
}

// afterNewline returns what follows the first line break of b.
func afterNewline(b []byte) []byte {
	_, rest, _ := bytes.Cut(b, []byte("\n"))
	return rest
}

// lastLines returns the last n lines of b and whether b has that many. A line
// break at the end of b does not start another line.
func lastLines(b []byte, n int) ([]byte, bool) {
	if len(b) == 0 {
		return b, false
	}
	start := len(bytes.TrimSuffix(b, []byte("\n"))) + 1
	for i := range n {
		start = bytes.LastIndexByte(b[:start-1], '\n') + 1
		if start == 0 {
			return b, i == n-1
		}
	}
	return b[start:], true
}
