// Package identity manages c9 node identities: an Ed25519 keypair plus the
// self-asserted user@machine name. Keys live in ~/.c9/keys.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// Identity is the self-asserted identity of a node.
type Identity struct {
	User    string
	Machine string
	Name    string // user@machine
	Key     ed25519.PrivateKey
}

// Pub returns the public key.
func (id *Identity) Pub() ed25519.PublicKey {
	return id.Key.Public().(ed25519.PublicKey)
}

// Fingerprint is the base64 public key, shown in the pin file.
func (id *Identity) Fingerprint() string {
	return base64.StdEncoding.EncodeToString(id.Pub())
}

// Home is the c9 state directory: $C9HOME, or ~ if unset.
func Home() string {
	if h := os.Getenv("C9HOME"); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return home
}

// Dir is the key directory, ~/.c9/keys.
func Dir() string {
	return filepath.Join(Home(), ".c9", "keys")
}

const (
	privFile = "id_ed25519"
	pubFile  = "id_ed25519.pub"
)

// Load reads the identity from disk.
func Load() (*Identity, error) {
	privPEM, err := os.ReadFile(filepath.Join(Dir(), privFile))
	if err != nil {
		return nil, fmt.Errorf("no identity found: run `c9 key generate`")
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return nil, fmt.Errorf("malformed key file")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := priv.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not ed25519")
	}
	u, m := osUserMachine()
	return &Identity{User: u, Machine: m, Name: u + "@" + m, Key: key}, nil
}

// Generate creates a fresh identity, refusing to overwrite unless force.
func Generate(force bool) (*Identity, error) {
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return nil, err
	}
	privPath := filepath.Join(Dir(), privFile)
	if !force {
		if _, err := os.Stat(privPath); err == nil {
			return nil, fmt.Errorf("identity already exists: %s (use -f to overwrite)", privPath)
		}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if err := os.WriteFile(filepath.Join(Dir(), pubFile), pubPEM, 0o644); err != nil {
		return nil, err
	}
	u, m := osUserMachine()
	return &Identity{User: u, Machine: m, Name: u + "@" + m, Key: key}, nil
}

func osUserMachine() (string, string) {
	userName := "c9"
	if cu, err := user.Current(); err == nil {
		userName = cu.Username
		if i := strings.LastIndexAny(userName, `\/`); i >= 0 {
			userName = userName[i+1:]
		}
	}
	machine, err := os.Hostname()
	if err != nil {
		machine = "localhost"
	}
	return strings.ToLower(userName), strings.ToLower(machine)
}
