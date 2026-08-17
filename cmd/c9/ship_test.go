package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSSHURL(t *testing.T) {
	cases := []struct {
		in           string
		user, host   string
		port         string
	}{
		{"ssh://s_01@ssh.lightning.ai", "s_01", "ssh.lightning.ai", "22"},
		{"s_01@ssh.lightning.ai:2222", "s_01", "ssh.lightning.ai", "2222"},
		{"root@10.0.0.5", "root", "10.0.0.5", "22"},
		{"ssh://user@host:2200", "user", "host", "2200"},
	}
	for _, c := range cases {
		u, h, p := parseSSHURL(c.in)
		if u != c.user || h != c.host || p != c.port {
			t.Fatalf("parseSSHURL(%q) = %q %q %q", c.in, u, h, p)
		}
	}
}

func TestDefaultName(t *testing.T) {
	cases := map[string]string{
		"ssh.lightning.ai": "lightning",
		"lightning.ai":     "lightning",
		"10.0.0.5":         "10.0.0.5",
		"box":              "box",
		"":                 "remote",
	}
	for in, want := range cases {
		if got := defaultName(in); got != want {
			t.Fatalf("defaultName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFreePort(t *testing.T) {
	p, err := freePort(5690)
	if err != nil {
		t.Fatal(err)
	}
	if p < 5690 || p > 5690+50 {
		t.Fatalf("port %d out of range", p)
	}
}

func TestFileSHA256(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "hash")
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("c9")
	f.Close()
	h1, err := fileSHA256(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(h1) != 64 {
		t.Fatalf("hash = %q", h1)
	}
	os.WriteFile(f.Name(), []byte("other"), 0o600)
	h2, _ := fileSHA256(f.Name())
	if h1 == h2 {
		t.Fatal("hash did not change with content")
	}
}

func TestCopyFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	os.WriteFile(src, []byte("payload"), 0o644)
	if err := copyFile(src, dst); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "payload" {
		t.Fatalf("copied = %q, %v", b, err)
	}
}
