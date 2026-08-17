// c9 is a decentralized universal computer: a node agent, mDNS discovery, and
// (from M2 on) the synthetic userspace that makes a network of machines look
// like one tree at /.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "login":
		err = login(os.Args[2:])
	case "ship":
		err = ship(os.Args[2:])
	case "shell":
		err = runShellCmd(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	case "key":
		err = key(os.Args[2:])
	case "ls":
		err = ls(os.Args[2:])
	case "registry":
		err = runRegistry(os.Args[2:])
	case "mount":
		err = runMount(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "c9:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: c9 <command> [args]

  login      start the session
  ship       one-line deployment: c9 ship ssh://user@host [-name folder]: agent + discovery + namespace, then a shell.
             after login, every computer is a folder under /
  shell      attach to a running namespace (c9 shell)
  serve      run the node agent alone (a computer that others can cd into)
  registry   run a registry alone
  mount      serve the universal root alone (mount it at /)
  key        manage the node identity (generate, show)
  ls         diagnostic: list nodes visible via mDNS (replaced by ls /)`)
}
