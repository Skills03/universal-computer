package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"9fans.net/go/plan9/client"

	"github.com/Skills03/universal-computer/internal/identity"
	"github.com/Skills03/universal-computer/internal/nine"
)

func testID(t *testing.T, name string) *identity.Identity {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &identity.Identity{User: name, Machine: "m", Name: name + "@m", Key: key}
}

func TestPinRoundTrip(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	id := testID(t, "sanjeev")
	if _, ok := Pinned("sanjeev@m"); ok {
		t.Fatal("unexpected pin")
	}
	if err := Pin("sanjeev@m", id.Pub()); err != nil {
		t.Fatal(err)
	}
	got, ok := Pinned("sanjeev@m")
	if !ok || !got.Equal(id.Pub()) {
		t.Fatal("pin mismatch")
	}
	if err := Unpin("sanjeev@m"); err != nil {
		t.Fatal(err)
	}
	if _, ok := Pinned("sanjeev@m"); ok {
		t.Fatal("pin not removed")
	}
}

func TestCertificateSelfSigned(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	id := testID(t, "rishabh")
	cert, err := Certificate(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("no certificate")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	// the TLS cert must be signed by the identity key: the pin is the
	// binding between transport and identity
	pub, ok := parsed.PublicKey.(ed25519.PublicKey)
	if !ok || !pub.Equal(id.Pub()) {
		t.Fatalf("cert pubkey %x != identity pubkey", pub)
	}
	// generated certs are cached: a second call returns the same one
	cert2, err := Certificate(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert2.Certificate) != len(cert.Certificate) {
		t.Fatal("cert not cached")
	}
}

// serveTLS starts a nine server over the identity's TLS listener.
func serveTLS(t *testing.T, id *identity.Identity) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := ListenTLS(ln, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tlsLn.Close() })
	root := nine.NewDir(0o555)
	root.Add("hello", nine.NewStaticFile("hello", 0o444, []byte("world\n")))
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				nine.Serve(conn, root)
			}()
		}
	}()
	return ln.Addr().String()
}

func readHello(t *testing.T, conn *tls.Conn) string {
	t.Helper()
	cc, err := client.NewConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	fsys, err := cc.Attach(nil, "tester", "")
	if err != nil {
		t.Fatal(err)
	}
	fid, err := fsys.Open("hello", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fid.Close()
	buf := make([]byte, 32)
	n, err := fid.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n])
}

func TestDialTLSKeyVerification(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	id := testID(t, "sanjeev")
	addr := serveTLS(t, id)

	// dialing with the right key works end to end
	conn, err := DialTLS("sanjeev@m", addr, id.Pub())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if got := readHello(t, conn); got != "world\n" {
		t.Fatalf("read = %q", got)
	}
	conn.Close()

	// a different key must be rejected (TOFU pin break)
	other := testID(t, "mallory")
	conn, err = DialTLS("sanjeev@m", addr, other.Pub())
	if err == nil {
		conn.Close()
		t.Fatal("key mismatch not detected")
	}

	// an unpinned... the key is the pin; a wrong-length key fails fast
	if _, err := DialTLS("sanjeev@m", addr, ed25519.PublicKey{}); err == nil {
		t.Fatal("empty key accepted")
	}
}

func TestDialTLSNoServer(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	id := testID(t, "gone")
	if _, err := DialTLS("gone@m", "127.0.0.1:1", id.Pub()); err == nil {
		t.Fatal("expected dial failure")
	}
}

var _ = time.Second

func TestDenySticks(t *testing.T) {
	t.Setenv("C9HOME", t.TempDir())
	id := testID(t, "sanjeev")
	if err := Pin("sanjeev@m", id.Pub()); err != nil {
		t.Fatal(err)
	}
	if _, ok := Pinned("sanjeev@m"); !ok {
		t.Fatal("pin missing")
	}
	if err := Deny("sanjeev@m"); err != nil {
		t.Fatal(err)
	}
	if _, ok := Pinned("sanjeev@m"); ok {
		t.Fatal("denied node still reads as pinned")
	}
	if !Denied("sanjeev@m") {
		t.Fatal("deny marker missing")
	}
	if err := Pin("sanjeev@m", id.Pub()); err != nil {
		t.Fatal(err)
	}
	if Denied("sanjeev@m") {
		t.Fatal("deny marker survives re-pin")
	}
}
