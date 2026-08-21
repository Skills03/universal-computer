package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/shell"
	"github.com/Skills03/universal-computer/internal/trust"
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
