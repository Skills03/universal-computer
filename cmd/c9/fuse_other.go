//go:build !linux

package main

import (
	"fmt"

	"c9/internal/nine"
)

func fuseMount(_ *nine.Dir, _ string) error {
	return fmt.Errorf("the -fuse mount requires linux")
}
