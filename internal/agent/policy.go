package agent

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Skills03/universal-computer/internal/nine"
	"github.com/Skills03/universal-computer/internal/pool"
	"github.com/Skills03/universal-computer/internal/registry"
)

// policy authorizes resource use on this node. A caller may allocate or
// execute if they are:
//   - unauthenticated (local/dev clients, "" attach name),
//   - the node's own user,
//   - holding a token granted by the owner via /ctl, or
//   - a member of a pool the owner is also a member of.
//
// Pool membership is the capability: joining a pool grants every other
// member access to your machine, and leaving revokes it.
type policy struct {
	owner   string
	regAddr string
	logf    func(string, ...any)
	ttl     time.Duration // pool cache lifetime; 0 = always fresh

	mu        sync.Mutex
	tokens    map[string]bool
	lastPools time.Time
	pools     []pool.Def
}

func newPolicy(owner, regAddr string, logf func(string, ...any)) *policy {
	return &policy{
		owner:   owner,
		regAddr: regAddr,
		logf:    logf,
		ttl:     10 * time.Second,
		tokens:  make(map[string]bool),
	}
}

// Allow implements nine.Gate.
func (p *policy) Allow(user string) error {
	if user == "" {
		return nil // unauthenticated dev clients
	}
	if user == p.owner {
		return nil
	}
	p.mu.Lock()
	ok := p.tokens[user]
	p.mu.Unlock()
	if ok {
		return nil
	}
	if p.shared(user) {
		return nil
	}
	if p.logf != nil {
		p.logf("[audit] denied user=%s on %s (no shared pool, no token)", user, p.owner)
	}
	return fmt.Errorf("access denied for %s on %s: no shared pool (owner can grant: echo 'token %s' > ctl)",
		user, p.owner, user)
}

// shared reports whether user and the owner share a pool, per the registry.
func (p *policy) shared(user string) bool {
	if p.regAddr == "" {
		return false
	}
	p.mu.Lock()
	ttl := p.ttl
	if ttl <= 0 || time.Since(p.lastPools) > ttl {
		p.pools, _ = registry.ListPools(p.regAddr)
		p.lastPools = time.Now()
	}
	pools := p.pools
	p.mu.Unlock()
	for _, d := range pools {
		if contains(d.Members, user) && contains(d.Members, p.owner) {
			return true
		}
	}
	return false
}

func contains(list []string, name string) bool {
	for _, m := range list {
		if m == name {
			return true
		}
	}
	return false
}

// ctlNode is the node's admin file: the owner grants and revokes tokens
// with writes, and reads list them.
func (p *policy) ctlNode() *nine.File {
	f := nine.NewFile("ctl", 0o644,
		func() int64 { return int64(len(p.tokensText())) },
		func(b []byte, off int64) (int, error) {
			t := []byte(p.tokensText())
			if off >= int64(len(t)) {
				return 0, nil
			}
			return copy(b, t[off:]), nil
		})
	f.Writer = func(b []byte, off int64) (int, error) {
		return len(b), p.command(string(b))
	}
	f.Gate = func(user string) error {
		if user != "" && user != p.owner {
			return fmt.Errorf("ctl: owner only")
		}
		return nil
	}
	return f
}

func (p *policy) tokensText() string {
	p.mu.Lock()
	names := make([]string, 0, len(p.tokens))
	for name := range p.tokens {
		names = append(names, name)
	}
	p.mu.Unlock()
	sort.Strings(names)
	if len(names) == 0 {
		return "tokens: none\n"
	}
	return "tokens: " + strings.Join(names, ", ") + "\n"
}

func (p *policy) command(text string) error {
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "token":
			if len(fields) < 2 {
				return fmt.Errorf("usage: token <name>")
			}
			p.mu.Lock()
			p.tokens[fields[1]] = true
			p.mu.Unlock()
		case "untoken":
			if len(fields) < 2 {
				return fmt.Errorf("usage: untoken <name>")
			}
			p.mu.Lock()
			delete(p.tokens, fields[1])
			p.mu.Unlock()
		default:
			return fmt.Errorf("usage: token <name> | untoken <name>")
		}
	}
	return nil
}
