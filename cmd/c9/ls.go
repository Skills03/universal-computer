package main

import (
	"flag"
	"fmt"
	"time"

	"github.com/Skills03/universal-computer/internal/mdns"
)

func ls(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ExitOnError)
	timeout := fs.Duration("t", 3*time.Second, "browse timeout")
	fs.Parse(args)
	entries, err := mdns.Browse(*timeout)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		fmt.Println("no nodes visible")
		return nil
	}
	for _, e := range entries {
		fmt.Printf("%-32s %s:%d\n", e.Instance, e.AddrIPv4, e.Port)
	}
	return nil
}
