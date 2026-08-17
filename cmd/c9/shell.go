package main

import (
	"flag"
	"fmt"
	"os"

	"c9/internal/identity"
	"c9/internal/shell"
	"c9/internal/trust"
)

// shellCmd attaches to a running namespace and drops into the c9 shell.
func runShellCmd(args []string) error {
	fs := flag.NewFlagSet("shell", flag.ExitOnError)
	port := fs.Int("port", 5641, "namespace port")
	fs.Parse(args)

	id, err := identity.Load()
	if err != nil {
		return err
	}
	fsys, err := trust.DialNS(fmt.Sprintf("127.0.0.1:%d", *port), id.Pub())
	if err != nil {
		return err
	}
	defer fsys.Close()
	s := shell.New(fsys, id.Name, os.Stdin, os.Stdout, os.Stderr)
	return s.Run()
}
