//go:build !linux

package main

import (
	"fmt"

	"github.com/Skills03/universal-computer/internal/nine"
)

func fuseMount(_ *nine.Dir, _ string) error {
	return fmt.Errorf("the -fuse mount requires linux")
}
