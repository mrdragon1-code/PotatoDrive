package accounts

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// ceremonyTTL is how long a passkey ceremony may take between its two steps.
const ceremonyTTL = 5 * time.Minute

const (
	// maxCeremonies bounds the unfinished ceremonies of each kind, so a flood
	// of anonymous logins cannot also block registrations.
	maxCeremonies = 10_000
	// maxPerOwner bounds the unfinished ceremonies one client address (for
	// logins) or one user (for registrations) may hold, so one client cannot
	// fill the table for everyone else.
	maxPerOwner = 16
)

type ceremonyKind int

const (
	ceremonyRegister ceremonyKind = iota + 1
	ceremonyLogin
)

type ceremony struct {
	kind    ceremonyKind
	owner   string
	userID  int64 // registration only
	session webauthn.SessionData
	expires time.Time
}

// ceremonies keeps the server side of passkey ceremonies between their begin
// and finish steps. The browser only gets an opaque random id, so it cannot
// change the challenge or the user a ceremony is for. Each ceremony can be
// finished once.
type ceremonies struct {
	mu      sync.Mutex
	pending map[string]ceremony
	perKind map[ceremonyKind]int
	perOwn  map[string]int
}

func newCeremonies() *ceremonies {
	return &ceremonies{
		pending: make(map[string]ceremony),
		perKind: make(map[ceremonyKind]int),
		perOwn:  make(map[string]int),
	}
}

// remove drops one ceremony and its counts. The caller holds cs.mu.
func (cs *ceremonies) remove(id string, c ceremony) {
	delete(cs.pending, id)
	cs.perKind[c.kind]--
	if cs.perOwn[c.owner]--; cs.perOwn[c.owner] <= 0 {
		delete(cs.perOwn, c.owner)
	}
}

// sweep drops every expired ceremony. The caller holds cs.mu.
func (cs *ceremonies) sweep(now time.Time) {
	for id, c := range cs.pending {
		if !now.Before(c.expires) {
			cs.remove(id, c)
		}
	}
}

// put stores c for owner and returns its id. It refuses with ErrBusy when the
// owner or the kind is at its limit even after expired ceremonies are dropped.
func (cs *ceremonies) put(c ceremony, owner string, now time.Time) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	full := func() bool { return cs.perKind[c.kind] >= maxCeremonies || cs.perOwn[owner] >= maxPerOwner }
	if full() {
		cs.sweep(now)
		if full() {
			return "", ErrBusy
		}
	}
	c.owner = owner
	c.expires = now.Add(ceremonyTTL)
	cs.pending[id] = c
	cs.perKind[c.kind]++
	cs.perOwn[owner]++
	return id, nil
}

// take removes and returns the ceremony with id if it is of the given kind and
// has not expired. A ceremony of another kind is left in place, so guessing
// the kind cannot burn someone else's ceremony.
func (cs *ceremonies) take(id string, kind ceremonyKind, now time.Time) (ceremony, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	c, ok := cs.pending[id]
	if !ok || c.kind != kind {
		return ceremony{}, false
	}
	cs.remove(id, c)
	if !now.Before(c.expires) {
		return ceremony{}, false
	}
	return c, true
}
