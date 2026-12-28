package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/coder/websocket"

	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// openPTY returns both ends of a new terminal, 200 columns wide.
func openPTY(t *testing.T) (master, tty *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	var unlock, number int32
	size := [4]uint16{50, 200}
	raw, err := master.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	err = raw.Control(func(fd uintptr) {
		for request, arg := range map[uintptr]unsafe.Pointer{
			syscall.TIOCSPTLCK: unsafe.Pointer(&unlock),
			syscall.TIOCGPTN:   unsafe.Pointer(&number),
			syscall.TIOCSWINSZ: unsafe.Pointer(&size),
		} {
			if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(arg)); errno != 0 {
				t.Errorf("ioctl %x: %v", request, errno)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return master, tty
}

// shellOn connects the WebSocket to a real shell on a terminal, as Arcane does
// with docker exec. The output goes out in messages of at most frame bytes.
func shellOn(t *testing.T, frame int, argv ...string) func(context.Context, *websocket.Conn) {
	t.Helper()
	return func(ctx context.Context, conn *websocket.Conn) {
		master, tty := openPTY(t)
		defer master.Close()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TERM=xterm", "HOME=" + t.TempDir()}
		if err := cmd.Start(); err != nil {
			t.Error(err)
			return
		}
		tty.Close()
		defer func() { _ = cmd.Wait() }()
		defer func() { _ = cmd.Process.Kill() }()
		go func() {
			for {
				_, data, err := conn.Read(ctx)
				if err != nil {
					// Closing the terminal ends the read below even if a
					// child of the shell ignores the hangup.
					_ = cmd.Process.Kill()
					_ = master.Close()
					return
				}
				if _, err := master.Write(data); err != nil {
					return
				}
			}
		}()
		buf := make([]byte, frame)
		for {
			n, err := master.Read(buf)
			if n > 0 && conn.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
				return
			}
			if err != nil {
				_ = conn.Close(websocket.StatusNormalClosure, "shell exited")
				return
			}
		}
	}
}

// shells returns /bin/sh and every other shell of the host that an image may
// have as /bin/sh.
func shells() map[string][]string {
	found := map[string][]string{"sh": {"/bin/sh"}}
	for name, argv := range map[string][]string{
		"dash": {"dash"}, "bash": {"bash"}, "bash-posix": {"bash", "--posix"}, "busybox": {"busybox", "sh"},
	} {
		if _, err := exec.LookPath(argv[0]); err == nil {
			found[name] = argv
		}
	}
	return found
}

func TestExecInRealShells(t *testing.T) {
	t.Parallel()

	const quoted = "printf '%s\\n' 'Grüße \"$HOME\" !!'\nx=\"it's\t100%\"\necho \"$x\" | cat\nprintf '%s\n' 'a\\b' `echo ok`\n"
	long := "echo '" + strings.Repeat("ü", (tools.MaxCommandBytes-7)/2) + "'"
	long += strings.Repeat(" ", tools.MaxCommandBytes-len(long))
	for name, argv := range shells() {
		for _, tt := range []struct {
			name, command string
			frame         int
			code          int
			want          string
		}{
			{"exit 0", "echo hello", 4096, 0, "hello\n"},
			{"exit 3", "echo hello-exec; exit 3", 4096, 3, "hello-exec\n"},
			{"no output", "true", 4096, 0, ""},
			{"no final newline", "printf abc", 4096, 0, "abc"},
			{"both outputs", "echo out; echo err >&2", 4096, 0, "out\nerr\n"},
			{"quotes, several lines", quoted, 4096, 0, "Grüße \"$HOME\" !!\nit's\t100%\na\\b\nok\n"},
			{"tiny messages", "echo a; echo b; exit 7", 1, 7, "a\nb\n"},
			{"longest command", long, 4096, 0, strings.Repeat("ü", (tools.MaxCommandBytes-7)/2) + "\n"},
			{"no input", "cat; echo end", 4096, 0, "end\n"},
			{"colors", `printf '\033[1;31mred\033[0m \033]0;title\007x\n'`, 4096, 0, "red x\n"},
			{"missing program", "/nonexistent/x 2>/dev/null", 4096, 127, ""},
		} {
			t.Run(name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				f := newTerminal(t, shellOn(t, tt.frame, argv...), nil)
				res := decodeExec(t, f.ok(t, tt.command))
				if res.Status != "done" || res.ExitCode == nil || *res.ExitCode != tt.code || res.Output != tt.want || res.Truncated {
					t.Errorf("answer = %+v, want exit code %d and %q", res, tt.code, tt.want)
				}
			})
		}

		t.Run(name+"/syntax error", func(t *testing.T) {
			t.Parallel()
			res := decodeExec(t, newTerminal(t, shellOn(t, 4096, argv...), nil).ok(t, "echo 'open"))
			if res.Status != "done" || res.ExitCode == nil || *res.ExitCode == 0 || res.Output == "" {
				t.Errorf("answer = %+v, want a failure with a message", res)
			}
		})

		// More than the limit: the end and the exit code stay.
		t.Run(name+"/large output", func(t *testing.T) {
			t.Parallel()
			res := decodeExec(t, newTerminal(t, shellOn(t, 4096, argv...), nil).ok(t,
				"i=0; while [ $i -lt 20000 ]; do i=$((i+1)); echo line $i; done; exit 5"))
			if res.ExitCode == nil || *res.ExitCode != 5 || !res.Truncated || len(res.Output) > 10<<10 ||
				!strings.HasPrefix(res.Output, "line ") || !strings.HasSuffix(res.Output, "\nline 20000\n") {
				t.Errorf("exit code %v, truncated %v, %d bytes: %.60q", res.ExitCode, res.Truncated, len(res.Output), res.Output)
			}
		})
	}
}

// The time limit ends the call, not with an error, and shows the output so far.
func TestExecTimeLimit(t *testing.T) {
	t.Parallel()

	f := newTerminal(t, shellOn(t, 4096, "/bin/sh"), func(o *Options) { o.WriteTimeout = time.Second })
	out := f.ok(t, "echo begun; sleep 30")
	if want := `{"status":"running","output":"begun\n","note":"` + execRunningNote + `"}`; out != want {
		t.Errorf("answer = %s, want %s", out, want)
	}
	f.waitClosed(t)
}

func TestExecCanceled(t *testing.T) {
	t.Parallel()

	f := newTerminal(t, shellOn(t, 4096, "/bin/sh"), nil)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(300*time.Millisecond, cancel)
	start := time.Now()
	_, err := f.client.Call(ctx, execTool, execArgs("sleep 30"))
	if _, ok := errors.AsType[*CallError](err); !ok || !strings.Contains(err.Error(), "call canceled") {
		t.Errorf("err = %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the call took %s", d)
	}
	f.waitClosed(t)
}

func TestExecOverHTTPS(t *testing.T) {
	t.Parallel()

	f := newTerminalTLS(t, shellOn(t, 4096, "/bin/sh"))
	if res := decodeExec(t, f.ok(t, "echo tls")); res.Output != "tls\n" {
		t.Errorf("answer = %+v", res)
	}
	if r := f.last.Load(); r.TLS == nil || r.Header.Get("X-API-Key") != testKey || r.Method != http.MethodGet {
		t.Errorf("request = %+v", r)
	}
}
