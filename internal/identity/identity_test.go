package identity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateLoadRoundTrip(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	id, err := Generate(false)
	if err != nil {
		t.Fatal(err)
	}
	if id.Name == "" || !strings.Contains(id.Name, "@") {
		t.Fatalf("name = %q", id.Name)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Name != id.Name || loaded.Fingerprint() != id.Fingerprint() {
		t.Fatalf("loaded %s %s != generated %s %s",
			loaded.Name, loaded.Fingerprint(), id.Name, id.Fingerprint())
	}
	if _, err := os.Stat(filepath.Join(Dir(), privFile)); err != nil {
		t.Fatalf("key file: %v", err)
	}
}

func TestGenerateRefusesOverwrite(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	if _, err := Generate(false); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(false); err == nil {
		t.Fatal("expected refusal to overwrite")
	}
	regen, err := Generate(true)
	if err != nil {
		t.Fatalf("force overwrite: %v", err)
	}
	if regen == nil {
		t.Fatal("nil identity")
	}
}

func TestLoadMissing(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	if _, err := Load(); err == nil {
		t.Fatal("expected error for missing identity")
	}
}

func TestHomeOverride(t *testing.T) {
	t.Setenv("C9HOME", "/tmp/c9test")
	if Home() != "/tmp/c9test" {
		t.Fatalf("Home = %q", Home())
	}
}
