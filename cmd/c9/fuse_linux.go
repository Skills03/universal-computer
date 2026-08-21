//go:build linux

package main

import (
	"github.com/Skills03/universal-computer/internal/fuse"
	"github.com/Skills03/universal-computer/internal/nine"
)

func fuseMount(root *nine.Dir, mountpoint string) error {
	return fuse.Mount(root, mountpoint)
}
