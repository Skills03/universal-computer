// Package pool defines the signed pool definition: {name, owner, seq,
// members, policy} signed by the owner's identity key. Seq + signature form
// a total order over a pool's history, so any copy of the definition is
// verifiable against the owner's public key alone.
package pool

import (
	"crypto/ed25519"
	"fmt"
	"strings"
)

// Policies.
const (
	PolicyOpen   = "open"
	PolicyInvite = "invite"
)

// Def is one version of a pool definition.
type Def struct {
	Name    string
	Owner   string
	Seq     int
	Members []string
	Policy  string
	Sig     []byte
}

// Canonical returns the byte-exact string that gets signed.
func (d *Def) Canonical() string {
	return fmt.Sprintf("c9-pool-v1\n%s\n%s\n%d\n%s\n%s\n",
		d.Name, d.Owner, d.Seq, strings.Join(d.Members, ","), d.Policy)
}

// Sign fills d.Sig with the owner's signature.
func (d *Def) Sign(key ed25519.PrivateKey) {
	d.Sig = ed25519.Sign(key, []byte(d.Canonical()))
}

// Verify checks the signature against the owner's public key.
func (d *Def) Verify(ownerPub ed25519.PublicKey) bool {
	if len(d.Sig) != ed25519.SignatureSize || len(ownerPub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ownerPub, []byte(d.Canonical()), d.Sig)
}

// AddMember returns a new def (seq+1) with the member added. Caller signs.
func (d *Def) AddMember(name string) *Def {
	for _, m := range d.Members {
		if m == name {
			return nil
		}
	}
	n := *d
	n.Members = append(append([]string{}, d.Members...), name)
	n.Seq = d.Seq + 1
	return &n
}

// RemoveMember returns a new def (seq+1) without the member. Caller signs.
func (d *Def) RemoveMember(name string) *Def {
	n := *d
	out := make([]string, 0, len(d.Members))
	for _, m := range d.Members {
		if m != name {
			out = append(out, m)
		}
	}
	if len(out) == len(d.Members) {
		return nil
	}
	n.Members = out
	n.Seq = d.Seq + 1
	return &n
}
