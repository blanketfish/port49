package server

import (
	"io"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/daemon/authen"
	"github.com/blanketfish/port49/internal/daemon/limits"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/token"
)

// Closing a TCP socket that holds unread bytes makes the kernel send a reset,
// and a client can lose a reply that way if the reset overtakes it. It cannot
// here: a reply written before the close is already in the client's queue, and
// the reset that follows leaves it readable. The order is forced: the client
// writes more after its START than the server will ever read (the server is
// in the failure delay, and ends the session after the FAIL), so the close
// has unread bytes to reset over.
func TestAReplyIsReadAfterACloseWithUnreadBytes(t *testing.T) {
	log := &syncBuffer{}
	ts := newLaneServerWith(t, log, memory.New(time.Now), nil, 300*time.Millisecond, time.Millisecond, nil)
	c := dial(t, ts.addr, []byte("k2"))
	c.sid, c.seq = 1, 1
	c.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("mallory"), Port: []byte("vty1"),
		Data: []byte("p49_wrong")}.Encode(), 0) // inline: the server closes after the FAIL
	inDelay(t, ts, 1)
	if _, err := c.conn.Write(make([]byte, 4096)); err != nil { // never read: the read loop is in dispatch
		t.Fatal(err)
	}
	h, body := recvWithin(t, c, 5*time.Second)
	r, err := wire.DecodeAuthenReply(body)
	if err != nil || h.SessionID != 1 || r.Status != wire.AuthenStatusFail {
		t.Fatalf("session %d, status %d, err %v: want the FAIL", h.SessionID, r.Status, err)
	}
	ts.shutdown()
}

// A store gone resets held connections at once (Deps.Abort; L28), without
// waiting for a reply still owed, so a session in its failure delay gets the
// FAIL or a reset, whichever the close reaches first. Either way the
// connection ends within the bound, and no other answer comes.
func TestAnAbortWithAReplyOwedEndsAtOnceWithTheFailOrAReset(t *testing.T) {
	var fails, resets int
	for range 20 {
		log := &syncBuffer{}
		ts := newAbortingServer(t, log)
		c := dial(t, ts.addr, []byte("k2"))
		c.sid, c.seq = 1, 1
		c.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
			Service: wire.AuthenServiceLogin, User: []byte("mallory"), Port: []byte("vty1"),
			Data: []byte("p49_wrong")}.Encode(), 0)
		inDelay(t, ts, 1)
		ts.cancel()
		began := time.Now()
		c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		hb := make([]byte, wire.HeaderLen)
		if _, err := io.ReadFull(c.conn, hb); err != nil {
			resets++
		} else {
			h, _ := wire.DecodeHeader(hb)
			body := make([]byte, h.Length)
			_, _ = io.ReadFull(c.conn, body)
			r, err := wire.DecodeAuthenReply(wire.Obfuscate(h, c.key, body))
			if err != nil || r.Status != wire.AuthenStatusFail {
				t.Fatalf("status %d, err %v: want the FAIL or a reset", r.Status, err)
			}
			fails++
		}
		if time.Since(began) > 2*time.Second {
			t.Fatalf("the close took %v", time.Since(began))
		}
		ts.shutdown()
	}
	t.Logf("FAIL read %d times, reset first %d times", fails, resets)
}

// newAbortingServer is a lane server with a 30s failure delay whose close is
// a store gone (Deps.Abort true).
func newAbortingServer(t *testing.T, log *syncBuffer) *testServer {
	t.Helper()
	st := memory.New(time.Now)
	return newTestServerOn(t, log, st, nil, func(d *Deps) {
		lim := limits.New(limits.Config{PerNASConnections: 2, IdleTimeout: time.Second,
			MalformedBackoffBase: time.Millisecond, MalformedBackoffMax: time.Millisecond, MalformedWindow: time.Minute,
			AuthFailureDelayBase: 30 * time.Second, AuthFailureDelayMax: 30 * time.Second,
			AuthFailureWindow: time.Minute}, time.Now)
		var ids atomic.Int64
		d.Limits = lim
		d.Abort = func() bool { return true }
		d.Authen = authen.New(st, d.Log, lim, d.Metrics, time.Now,
			func() string { return "ctx" + strconv.FormatInt(ids.Add(1), 10) },
			15*time.Minute, 2*time.Hour, time.Hour, time.Hour, token.NewTagWindow(token.TagKey([]byte("server_test"))))
	}, nil)
}
