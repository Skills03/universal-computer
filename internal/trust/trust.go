// Package trust manages TOFU key pins and the self-signed TLS transport
// that carries 9P between nodes. Pins live in ~/.c9/pins, one file per node
// name, holding the base64 Ed25519 identity key.
package trust

import (
	"crypto/ed25519"

	"9fans.net/go/plan9/client"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/Skills03/universal-computer/internal/identity"
)

// ErrUnpinned is returned when accessing a node whose key is not yet pinned.
var ErrUnpinned = errors.New("node not pinned: echo yes > pin")

// PinDir is the pin directory, ~/.c9/pins.
func PinDir() string {
	return filepath.Join(identity.Home(), ".c9", "pins")
}

func pinPath(name string) string {
	return filepath.Join(PinDir(), name)
}

// Pinned returns the stored public key for a node name, if any.
func Pinned(name string) (ed25519.PublicKey, bool) {
	b, err := os.ReadFile(pinPath(name))
	if err != nil {
		return nil, false
	}
	key, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil {
		return nil, false
	}
	if len(key) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(key), true
}

// Deny marks a node explicitly untrusted: access fails until re-pinned.
// It sticks where a plain unpin would be silently re-trusted on next use.
func Deny(name string) error {
	if err := os.MkdirAll(PinDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(pinPath(name), []byte("deny"), 0o600)
}

// Denied reports whether a node has been explicitly denied.
func Denied(name string) bool {
	b, err := os.ReadFile(pinPath(name))
	return err == nil && string(b) == "deny"
}

// Pin stores a node's key.
func Pin(name string, key ed25519.PublicKey) error {
	if err := os.MkdirAll(PinDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(pinPath(name), []byte(base64.StdEncoding.EncodeToString(key)), 0o600)
}

// Unpin forgets a node's key.
func Unpin(name string) error {
	return os.Remove(pinPath(name))
}

// CertDir is the TLS certificate directory, ~/.c9/certs.
func CertDir() string {
	return filepath.Join(identity.Home(), ".c9", "certs")
}

// Certificate returns the node's self-signed TLS certificate, signed by the
// identity key, generating and caching it on first use.
func Certificate(id *identity.Identity) (tls.Certificate, error) {
	dir := CertDir()
	fileFP := base64.RawURLEncoding.EncodeToString(id.Pub())
	crt := filepath.Join(dir, fileFP+".crt")
	key := filepath.Join(dir, fileFP+".key")
	if _, err := os.Stat(crt); err == nil {
		if _, err := os.Stat(key); err == nil {
			return tls.LoadX509KeyPair(crt, key)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: id.Name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.Pub(), id.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(id.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(crt, crtPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(crtPEM, keyPEM)
}

// ListenTLS wraps a listener in TLS using the identity's self-signed cert.
func ListenTLS(ln net.Listener, id *identity.Identity) (net.Listener, error) {
	cert, err := Certificate(id)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}), nil
}

// DialTLS dials a node over TLS and verifies that its certificate is signed
// with the expected identity key. The connection is otherwise unverified
// (self-signed): the key check is the security boundary.
func DialTLS(name, addr string, key ed25519.PublicKey) (*tls.Conn, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return fmt.Errorf("%s: certificate is not ed25519", name)
			}
			if !pub.Equal(key) {
				return fmt.Errorf("%s: key mismatch (pin broken)", name)
			}
			return nil
		},
	}
	conn, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", name, err)
	}
	return conn, nil
}

// DialNS dials a namespace server over TLS, verifying its identity key,
// and attaches.
func DialNS(addr string, key ed25519.PublicKey) (*client.Fsys, error) {
	conn, err := DialTLS("namespace@"+addr, addr, key)
	if err != nil {
		return nil, err
	}
	cc, err := client.NewConn(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	fsys, err := cc.Attach(nil, "", "")
	if err != nil {
		cc.Close()
		return nil, err
	}
	return fsys, nil
}

// RegName is the pin-store name for a registry, keyed by its address.
func RegName(addr string) string { return "registry@" + addr }

// DialReg dials a registry over TLS, pinning its key on first use (TOFU)
// and verifying it on every later dial.
func DialReg(addr string) (*client.Fsys, error) {
	conn, err := regConn(addr)
	if err != nil {
		return nil, err
	}
	cc, err := client.NewConn(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	fsys, err := cc.Attach(nil, "", "")
	if err != nil {
		cc.Close()
		return nil, err
	}
	return fsys, nil
}

func regConn(addr string) (*tls.Conn, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return fmt.Errorf("registry %s: certificate is not ed25519", addr)
			}
			if pinned, ok := Pinned(RegName(addr)); ok {
				if !pinned.Equal(pub) {
					return fmt.Errorf("registry %s: key changed (pin broken)", addr)
				}
				return nil
			}
			if err := Pin(RegName(addr), pub); err != nil {
				return fmt.Errorf("registry %s: pin: %w", addr, err)
			}
			return nil
		},
	}
	return tls.Dial("tcp", addr, cfg)
}
