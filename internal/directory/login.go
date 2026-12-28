package directory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/blanketfish/port49/internal/printsafe"
)

// ErrLoginRefused is Offer's answer when the directory refused a changed credential: the old one stays in use, and the new one
// is kept for later.
var ErrLoginRefused = errors.New("directory: the login was refused")

// ErrOfferSuperseded is Offer's answer when the login or another offer changed while it was binding: the newer one counts, and this
// one is tried again at the next look if the file still holds it.
var ErrOfferSuperseded = errors.New("directory: another login came first")

// bindTicket is what a bind began with: the Dialer, which login it is, and the generations to compare when the bind ends.
type bindTicket struct {
	dial       Dialer
	offered    bool // the changed login, tried in place of the one in use
	offeredGen int
	loginGen   int
	id         int // key of binds and retiring
}

// dialerLocked is the Dialer for a bind to s that begins now. While s, or the pool, is refusing the login in use and a changed
// credential was refused earlier, the changed one takes every other bind in place of the one in use: the directory may have
// taken it since. Otherwise it is the one in use. The bind is counted until finishLocked.
func (p *Pool) dialerLocked(s *serverState) bindTicket {
	tk := bindTicket{dial: p.dial, offeredGen: p.offeredAt, loginGen: p.loginGen, id: p.loginGen}
	if p.offered != nil && (s.refuseStep > 0 || p.holdStep > 0) {
		p.offeredTurn = !p.offeredTurn
		if p.offeredTurn {
			tk.dial, tk.offered, tk.id = p.offered, true, -p.offeredAt
		}
	}
	p.binds[tk.id]++
	return tk
}

// finishLocked ends a bind that began with tk. A bind that began under a login or an offer that has been replaced since is no news
// about the one in use: its refusal steps no hold-off, and its acceptance changes no login. An accepted changed login is the
// one in use from now.
func (p *Pool) finishLocked(s *serverState, probe bool, tk bindTicket, err error) (adopted bool) {
	p.binds[tk.id]--
	if p.binds[tk.id] <= 0 {
		delete(p.binds, tk.id)
	}
	defer p.reapLocked()
	if tk.loginGen != p.loginGen || (tk.offered && tk.offeredGen != p.offeredAt) {
		if probe {
			p.probing = false
		}
		return false
	}
	p.bindDoneLocked(s, probe, err)
	if err == nil {
		defer p.closeStaleLocked(s)
	}
	if tk.offered && err == nil {
		p.adoptLocked(tk.dial, p.offeredRetire)
		p.accepted[s] = true
		return true
	}
	return false
}

// release ends a query's hold on the connection of server i.
func (p *Pool) release(i int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s := p.srv[i]; s.users > 0 {
		s.users--
		p.closeStaleLocked(s)
	}
}

// closeStaleLocked closes the connection of server s that was bound with a login that has been replaced, when no query holds it and
// a bind with the login in use has worked on s: before that the old connection is the one that works there.
func (p *Pool) closeStaleLocked(s *serverState) {
	if s.conn != nil && s.connLogin != p.loginGen && s.users == 0 && p.accepted[s] {
		_ = s.conn.Close()
		s.conn = nil
		s.gen++
	}
}

// reapLocked frees the credentials of every replaced login that no bind uses.
func (p *Pool) reapLocked() {
	kept := p.retiring[:0]
	for _, r := range p.retiring {
		if p.binds[r.id] > 0 || p.heldLocked(r.id) {
			kept = append(kept, r)
			continue
		}
		if r.f != nil {
			go r.f()
		}
	}
	p.retiring = kept
}

// heldLocked is whether a connection that a server holds was bound with login gen id: what that login holds is not freed under it.
func (p *Pool) heldLocked(id int) bool {
	return id >= 0 && slices.ContainsFunc(p.srv, func(s *serverState) bool { return s.conn != nil && s.connLogin == id })
}

// dropOfferedLocked forgets the changed login that was waiting, and frees what it holds.
func (p *Pool) dropOfferedLocked() {
	if p.offered != nil || p.offeredRetire != nil {
		p.retiring = append(p.retiring, retireEntry{-p.offeredAt, p.offeredRetire})
	}
	p.offered, p.offeredRetire, p.offeredTurn, p.offeredAt = nil, nil, false, 0
	p.reapLocked()
}

// adoptLocked makes d the credential in use. A changed credential that the directory accepted is the answer to every refusal
// that the old one earned, so every hold-off and every server's backoff ends. What the old login held is freed once its last bind
// ends.
func (p *Pool) adoptLocked(d Dialer, retire func()) {
	if p.retire != nil {
		p.retiring = append(p.retiring, retireEntry{p.loginGen, p.retire})
	}
	p.loginGen++
	p.dial, p.retire = d, retire
	p.accepted, p.lagStep, p.lagUntil = map[*serverState]bool{}, 0, time.Time{}
	// What was waiting is superseded: the dialer that was accepted, if it was the waiting one, is now in use and not to be freed.
	p.offered, p.offeredRetire, p.offeredTurn, p.offeredAt = nil, nil, false, 0
	if p.holdStep > 0 {
		p.say("directory: the new login was accepted; the bind hold-off cleared")
	}
	p.holdStep, p.holdUntil = 0, time.Time{}
	for _, s := range p.srv {
		s.refuseStep, s.refuseUntil = 0, time.Time{}
		p.setUpLocked(s)
	}
	p.reapLocked()
}

// Withdraw forgets the changed login that Offer found refused, and frees what it holds: the file holds the login in use again, so
// the one that was refused is not to be tried in its place any more.
func (p *Pool) Withdraw() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropOfferedLocked() // a bind under way with it is no news when it ends: offeredAt is 0
}

// SetRetire sets what is freed when the login the pool was made with is replaced and no bind uses it any more.
func (p *Pool) SetRetire(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retire = f
}

// Offered is whether a changed credential that the directory refused is waiting for the day it takes it: the file has a credential
// that is not in use.
func (p *Pool) Offered() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.offered != nil
}

// Offer is OfferWith with nothing to free.
func (p *Pool) Offer(ctx context.Context, dial Dialer) error { return p.OfferWith(ctx, dial, nil) }

// answered is whether err is a server's answer to the bind, as against no answer: a network error, a timeout, busy or unavailable.
// Every other result code, the 19 and 53 that some directories send for a locked account among them, is a verdict.
func answered(err error) bool {
	if Refusal(err) {
		return true
	}
	var le *ldap.Error
	if !errors.As(err, &le) || le.ResultCode >= 200 {
		return false
	}
	switch le.ResultCode {
	case ldap.LDAPResultBusy, ldap.LDAPResultUnavailable, ldap.LDAPResultOther, ldap.LDAPResultTimeLimitExceeded:
		return false
	}
	return true
}

// OfferWith tries dial, made with a changed credential, with one bind, even during a hold-off: a person has just changed something,
// and one bind is all it costs. It is bounded by the health check's timeout, so that a server that says nothing holds nothing up.
// nil: the directory accepted it, and it is the credential in use from now, on every hold-off ended. retire is then called once the
// last bind with the old login has ended. ErrLoginRefused: the old one stays in use, and the new one is kept, to be tried in the old
// one's place when the old one is refused, inside the hold-off and with no bind more; retire is then the pool's to call, when the
// offer is replaced, withdrawn or taken. Another error: no server answered, which is no verdict, and retire is still the
// caller's; offer it again at the next look. One caller at a time.
func (p *Pool) OfferWith(ctx context.Context, dial Dialer, retire func()) error {
	if p.cfg.HealthTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.cfg.HealthTimeout)
		defer cancel()
	}
	p.mu.Lock()
	i := p.bestLocked(-1)
	if i < 0 {
		p.mu.Unlock()
		return errors.New("directory: no server to try the new login on: every breaker is open")
	}
	s := p.srv[i]
	p.offeredGen++
	gen, login := p.offeredGen, p.loginGen
	p.mu.Unlock()
	conn, err := dialWithin(ctx, dial, s.Server)
	if err == nil {
		_ = conn.Close()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if gen != p.offeredGen || login != p.loginGen {
		return ErrOfferSuperseded
	}
	switch {
	case err == nil:
		p.dropOfferedLocked()
		p.adoptLocked(dial, retire)
		p.accepted[s] = true
		p.closeStaleLocked(s)
		return nil
	case answered(err):
		p.dropOfferedLocked()
		p.offered, p.offeredRetire, p.offeredAt = dial, retire, gen
		p.m.DirectoryQueries.WithLabelValues(s.Label(), "refused").Inc()
		return fmt.Errorf("%w by %s", ErrLoginRefused, s.Label())
	}
	return fmt.Errorf("directory: %s did not answer the new login: %s", s.Label(), printsafe.Line(err.Error(), 300))
}

// dialWithin is dial(ctx, s), abandoned when ctx ends: a connection that comes back late is closed. The LDAP library's own dial
// takes its limit from the context's deadline, and still returns only when its handshake does.
func dialWithin(ctx context.Context, dial Dialer, s Server) (Client, error) {
	type result struct {
		c   Client
		err error
	}
	done := make(chan result, 1)
	go func() { c, err := dial(ctx, s); done <- result{c, err} }()
	select {
	case r := <-done:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-done; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}
