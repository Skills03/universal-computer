package pool

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func testDef(t *testing.T) (*Def, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Def{Name: "ml", Owner: "rishabh@box", Seq: 1, Members: []string{"rishabh@box"}, Policy: PolicyOpen}, key
}

func TestSignVerify(t *testing.T) {
	d, key := testDef(t)
	d.Sign(key)
	if !d.Verify(key.Public().(ed25519.PublicKey)) {
		t.Fatal("signature failed to verify")
	}
	d.Members = append(d.Members, "evil@box")
	if d.Verify(key.Public().(ed25519.PublicKey)) {
		t.Fatal("tampered def verified")
	}
}

func TestMembership(t *testing.T) {
	d, key := testDef(t)
	next := d.AddMember("sanjeev@box")
	if next == nil || next.Seq != 2 || len(next.Members) != 2 {
		t.Fatalf("AddMember = %+v", next)
	}
	if d.Seq != 1 || len(d.Members) != 1 {
		t.Fatalf("original mutated: %+v", d)
	}
	if dup := next.AddMember("sanjeev@box"); dup != nil {
		t.Fatal("duplicate member not rejected")
	}
	out := next.RemoveMember("rishabh@box")
	if out == nil || len(out.Members) != 1 || out.Members[0] != "sanjeev@box" || out.Seq != 3 {
		t.Fatalf("RemoveMember = %+v", out)
	}
	if next.Seq != 2 || len(next.Members) != 2 {
		t.Fatalf("next mutated: %+v", next)
	}
	out.Sign(key)
	if !out.Verify(key.Public().(ed25519.PublicKey)) {
		t.Fatal("membership change signature failed")
	}
}
