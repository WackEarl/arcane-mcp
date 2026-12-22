// Command arcane-mcp serves the Arcane manager API as MCP tools over
// Streamable HTTP.
//
// Sub-commands: serve (the default), healthcheck, version and tools.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/WackEarl/arcane-mcp/internal/app"
	"github.com/WackEarl/arcane-mcp/internal/config"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	exitOK      = app.ExitOK
	exitFailure = app.ExitFailure
	exitUsage   = app.ExitUsage
)

func main() {
	// The only background context of the program: the root of every other.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	code := run(ctx, config.OSEnv(), os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run executes one sub-command and returns the process exit code.
func run(ctx context.Context, env config.Env, args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "serve":
		return app.Serve(ctx, env, version, stderr, nil)
	case "healthcheck":
		return app.Healthcheck(ctx, env, stderr)
	case "version":
		fmt.Fprintf(stdout, "arcane-mcp %s\n", version)
		return exitOK
	case "tools":
		return runTools(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "arcane-mcp: unknown command %q (known: serve, healthcheck, version, tools)\n", cmd)
		return exitUsage
	}
}
