// Command arcane-mcp serves the Arcane manager API as MCP tools over
// Streamable HTTP.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const (
	exitOK    = 0
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one sub-command and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "version":
		fmt.Fprintf(stdout, "arcane-mcp %s\n", version)
		return exitOK
	default:
		fmt.Fprintf(stderr, "arcane-mcp: unknown command %q (known: version)\n", cmd)
		return exitUsage
	}
}
