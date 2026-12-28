package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/WackEarl/arcane-mcp/internal/openapi"
	"github.com/WackEarl/arcane-mcp/internal/policy"
	"github.com/WackEarl/arcane-mcp/internal/tools"
)

// runTools prints the tool table of a spec file, one line per tool:
// name, method, path, tag, separated by tabs and sorted by name.
func runTools(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tools", flag.ContinueOnError)
	fs.SetOutput(stderr)
	specFile := fs.String("spec-file", "", "OpenAPI document (JSON or .gz)")
	mode := fs.String("mode", string(policy.ReadOnly), "read-only, read-write or read-write-delete")
	exec := fs.Bool("exec", false, "offer container_exec (needs --mode read-write-delete)")
	policyFile := fs.String("policy-file", "", "JSON policy file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *specFile == "" {
		fmt.Fprintln(stderr, "arcane-mcp tools: --spec-file is required")
		return exitUsage
	}

	m, err := policy.ParseMode(*mode)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	var file policy.File
	if *policyFile != "" {
		if file, err = policy.LoadFile(*policyFile); err != nil {
			fmt.Fprintln(stderr, err)
			return exitUsage
		}
	}
	pol, err := policy.New(m, file)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	if *exec {
		if pol, err = pol.WithExec(); err != nil {
			fmt.Fprintln(stderr, err)
			return exitUsage
		}
	}
	doc, err := openapi.LoadFile(*specFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailure
	}
	table, err := tools.Build(doc, pol)
	if err != nil {
		fmt.Fprintln(stderr, err)
		if errors.Is(err, tools.ErrCollision) || errors.Is(err, tools.ErrParameter) || errors.Is(err, tools.ErrCatalog) {
			return exitUsage
		}
		return exitFailure
	}
	fmt.Fprint(stdout, tools.Golden(table))
	return exitOK
}
