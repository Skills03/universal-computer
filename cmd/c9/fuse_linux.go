//go:build linux

package main

import (
	"c9/internal/fuse"
	"c9/internal/nine"
)

func fuseMount(root *nine.Dir, mountpoint string) error {
	return fuse.Mount(root, mountpoint)
}
