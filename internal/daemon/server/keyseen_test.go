package server

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keyuse"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

type seenCall struct {
	device, keyRef string
	version        int
	addr           netip.Addr
	at             time.Time
}

type seenLog struct {
	mu    sync.Mutex
	calls []seenCall
}

func (l *seenLog) mark(device, keyRef string, version int, addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, seenCall{device, keyRef, version, addr, time.Now()})
}

func (l *seenLog) n() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.calls)
}

func (l *seenLog) all() []seenCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]seenCall(nil), l.calls...)
}

func seenStart(tok string) []byte {
	return wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("alice"), Data: []byte(tok)}.Encode()
}

// Each valid packet marks the key, not only the first of a connection, so a
// device that keeps one connection open for weeks doesn't look idle.
func TestEveryValidPacketMarksTheKey(t *testing.T) {
	var seen seenLog
	ts := newTestServerWith(t, &syncBuffer{}, memory.New(time.Now), nil, func(d *Deps) { d.KeySeen = seen.mark })
	c := dial(t, ts.addr, []byte("k2"))
	for i := range 2 {
		c.sid, c.seq = uint32(100+i), 1
		c.send(t, wire.TypeAuthen, seenStart("p49_e2e"), wire.FlagSingleConnect)
		c.recv(t)
		time.Sleep(20 * time.Millisecond) // the clock moves between the packets
	}
	if !waitFor(t, func() bool { return seen.n() == 2 }) {
		t.Fatalf("want a mark for each of two packets, got %d", seen.n())
	}
	got := seen.all()
	for _, c := range got {
		if c.device != "leaf-01" || c.keyRef != "prod_key" || c.version != 2 || c.addr != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("%+v", c)
		}
	}
	if !got[1].at.After(got[0].at) {
		t.Fatal("the second mark is not later than the first")
	}
}

// Whether the login was then refused doesn't matter: the key was right.
func TestARefusedLoginStillMarksTheKey(t *testing.T) {
	var seen seenLog
	ts := newTestServerWith(t, &syncBuffer{}, memory.New(time.Now), nil, func(d *Deps) { d.KeySeen = seen.mark })
	c := dial(t, ts.addr, []byte("k2"))
	c.send(t, wire.TypeAuthen, seenStart("p49_not_a_token"), 0)
	_, body := c.recv(t)
	if r, _ := wire.DecodeAuthenReply(body); r.Status == wire.AuthenStatusPass {
		t.Fatalf("the login passed: %+v", r)
	}
	if !waitFor(t, func() bool { return seen.n() == 1 }) {
		t.Fatal("a refused login did not mark the key")
	}
}

// A packet that only a retired version opens identifies the sender and nothing
// more: it is never recorded as a use.
func TestAPacketOnARetiredKeyMarksNothing(t *testing.T) {
	var seen seenLog
	log := &syncBuffer{}
	ts := newTestServerWith(t, log, memory.New(time.Now), nil, func(d *Deps) { d.KeySeen = seen.mark })
	c := dial(t, ts.addr, []byte("k1")) // version 1 is retired
	c.send(t, wire.TypeAuthen, seenStart("p49_e2e"), 0)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"matches_retired"`) }) {
		t.Fatalf("the retired packet was not told: %s", log.String())
	}
	if n := seen.n(); n != 0 {
		t.Fatalf("a retired key marked %d uses", n)
	}
}

// hangingUses is a store.KeyUses whose puts hang until the test ends.
type hangingUses struct {
	entered chan struct{}
	release chan struct{}
}

func (h *hangingUses) PutKeyReporter(context.Context, store.KeyReporter) error { return nil }
func (h *hangingUses) DropKeyReporter(context.Context, string) error           { return nil }
func (h *hangingUses) DropKeyVersion(context.Context, string, int) error       { return nil }
func (h *hangingUses) DropKeyUses(context.Context) error                       { return nil }
func (h *hangingUses) KeyUses(context.Context) ([]store.KeyUse, []store.KeyReporter, error) {
	return nil, nil, nil
}
func (h *hangingUses) PruneKeyUses(context.Context, time.Time, time.Time) (int, error) { return 0, nil }

func (h *hangingUses) PutKeyUses(ctx context.Context, _ []store.KeyUse) error {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	select {
	case <-h.release:
	case <-ctx.Done():
	}
	return errors.New("store gone")
}

// The login's path holds no wait for key use: with the store's puts hanging, a
// login passes in normal time, then again after they fail.
func TestALoginWorksWhileTheRecordCannotBeStored(t *testing.T) {
	st := memory.New(time.Now)
	for _, id := range []string{"e2e", "second"} {
		if _, err := st.PutToken(context.Background(), store.TokenKey{NAS: "leaf-01", Username: "alice"},
			store.Token{ID: id, Secret: []byte("p49_" + id), Kind: store.KindLogin, Principal: "user:alice@example.com",
				ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	tr := keyuse.New("aaa-1", time.Now)
	h := &hangingUses{entered: make(chan struct{}, 1), release: make(chan struct{})}
	ts := newTestServerWith(t, &syncBuffer{}, st, nil, func(d *Deps) {
		d.KeySeen = func(dev, ref string, v int, a netip.Addr) { tr.Mark(dev, ref, v, a) }
	})
	// registered last, so it runs first: the server's own stop waits for a login stuck in the mutation
	t.Cleanup(func() { close(h.release) })
	// a pass is stuck inside the store before the first login
	tr.Mark("leaf-99", "prod_key", 2, netip.MustParseAddr("127.0.0.1"))
	go tr.Save(context.Background(), h)
	select {
	case <-h.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the pass never reached the store")
	}
	for i, tok := range []string{"p49_e2e", "p49_second"} {
		begun := time.Now()
		done := make(chan wire.AuthenReply, 1)
		go func() {
			c := dial(t, ts.addr, []byte("k2"))
			c.send(t, wire.TypeAuthen, seenStart(tok), 0)
			_, body := c.recv(t)
			r, _ := wire.DecodeAuthenReply(body)
			done <- r
		}()
		select {
		case r := <-done:
			if r.Status != wire.AuthenStatusPass {
				t.Fatalf("login %d: %+v", i, r)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("login %d waited for the record of which key it used", i)
		}
		if d := time.Since(begun); d > time.Second {
			t.Fatalf("login %d took %v", i, d)
		}
	}
}
