package upstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// jsonStream is the media type of the progress stream of Arcane.
const jsonStream = "application/x-json-stream"

// maxStreamLine bounds one line of a stream; a longer one is dropped.
const maxStreamLine = 1 << 20

const runningNote = "the operation is still running in Arcane; follow it with the get_activity tool and the activityId"

// droppedLineNote tells the caller that readLine replaced a line. Such a line
// is not looked at, so an error in it would go unnoticed.
const droppedLineNote = "a line longer than 1 MiB was dropped from the output; it may have contained an error"

// streamResult is the answer of a streaming tool.
type streamResult struct {
	Status     string `json:"status"` // done, running or error
	ActivityID string `json:"activityId,omitempty"`
	OutputTail string `json:"output_tail"`
	Error      string `json:"error,omitempty"`
	Note       string `json:"note,omitempty"`
}

func (s streamResult) text() string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return s.Status
	}
	return string(bytes.TrimRight(buf.Bytes(), "\n"))
}

// stillRunning is the answer when the time limit of a streaming call ends
// before the operation does. It is not an error.
func stillRunning(res streamResult) (string, error) {
	res.Status = "running"
	if res.Note == "" {
		res.Note = runningNote
	} else {
		res.Note = runningNote + "; " + res.Note
	}
	return res.text(), nil
}

// readStream follows a progress stream to its end or to the time limit of
// ctx. Every line is redacted on its own before it enters the tail, so that
// cutting the tail cannot separate a secret from the name that marks it.
func (c *Client) readStream(ctx context.Context, body io.Reader) (string, error) {
	var (
		res  streamResult
		tail []byte
		done bool
		fail error
	)
	r := bufio.NewReaderSize(body, 32<<10)
	for !done && fail == nil {
		line, dropped, err := readLine(r)
		fail = err
		// A line cut off by an error may end in the middle of a secret.
		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
		if dropped {
			res.Note = droppedLineNote
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var msg map[string]any
		if json.Unmarshal(line, &msg) == nil {
			if id, _ := msg["activityId"].(string); id != "" {
				res.ActivityID = c.red.Text(id)
			}
			if v := msg["error"]; v != nil && v != "" && v != false {
				res.Error = c.shorten(errorMessage(line))
				if res.Error == "" {
					res.Error = "unknown error"
				}
			}
			done = msg["done"] == true
		}
		tail = append(append(tail, c.red.JSON(line)...), '\n')
		if int64(len(tail)) > 2*c.maxText {
			tail = append(tail[:0], tail[int64(len(tail))-c.maxText:]...)
		}
	}
	if int64(len(tail)) > c.maxText {
		tail = tail[int64(len(tail))-c.maxText:]
	}
	for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
		tail = tail[1:]
	}
	res.OutputTail = string(tail)

	switch {
	case res.Error != "":
	case done:
		res.Status = "done"
		return res.text(), nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return stillRunning(res)
	case ctx.Err() != nil:
		res.Error = ctxReason(ctx)
	default:
		res.Error = "the stream ended before the operation finished"
	}
	res.Status = "error"
	return "", &CallError{Msg: res.text()}
}

// readLine returns the next line without its end. A line longer than
// maxStreamLine is read to its end and replaced by a marker; dropped reports
// that, because Arcane could send the text of the marker itself.
func readLine(r *bufio.Reader) (line []byte, dropped bool, err error) {
	for {
		part, err := r.ReadSlice('\n')
		if !dropped {
			line = append(line, part...)
			dropped = len(line) > maxStreamLine
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if dropped {
			line = []byte("[line too long]")
		}
		return bytes.TrimRight(line, "\r\n"), dropped, err
	}
}
