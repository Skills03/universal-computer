package main

import (
	"flag"
	"fmt"

	"github.com/Skills03/universal-computer/internal/identity"
)

func key(args []string) error {
	fs := flag.NewFlagSet("key", flag.ExitOnError)
	force := fs.Bool("f", false, "overwrite existing identity")
	fs.Parse(args)
	switch fs.Arg(0) {
	case "", "generate":
		id, err := identity.Generate(*force)
		if err != nil {
			return err
		}
		fmt.Printf("generated identity %s\npubkey: %s\n", id.Name, id.Fingerprint())
		return nil
	case "show":
		id, err := identity.Load()
		if err != nil {
			return err
		}
		fmt.Printf("name:   %s\npubkey: %s\n", id.Name, id.Fingerprint())
		return nil
	default:
		return fmt.Errorf("unknown key command %q (generate, show)", fs.Arg(0))
	}
}
