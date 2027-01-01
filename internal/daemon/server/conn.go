package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/daemon/authen"
	"github.com/blanketfish/port49/internal/daemon/limits"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/keyring"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// maxLiveSessions bounds the per-connection session map. Only a single-connect
// connection can hold more than one unfinished session, and the session_id is
// chosen by the device, so without a bound one connection could name new
// session_ids until the daemon runs out of memory.
const maxLiveSessions = 64

// maxInFlight bounds the packets one single-connect connection answers at
// once (spec §13 decision 59).
const maxInFlight = 16

// unadmittedHeaderDeadline bounds how long a source that is not in the
// inventory may hold a connection before sending its first header. An
// admitted device gets the configured idle timeout; an unadmitted one has no
// claim on it. Thirty seconds times the per-source cap, per address, is a
// cheap way to sit on descriptors. Admission is already known at Accept, so
// this costs nothing to apply.
//
// This is not the global cap, which is limits.max_connections (Slots). It
// frees the place an unadmitted source holds in its pool sooner.
const unadmittedHeaderDeadline = 5 * time.Second

type conn struct {
	d Deps
	c net.Conn
	// raw is the TCP connection: c itself on the RFC 8907 listener, and
	// beneath the TLS connection on the RFC 9887 one. A reset is made on it.
	raw      net.Conn
	mismatch bool        // admitted, on the listener its transport is not (spec §10)
	tls      *tlsSession // set once a TLS handshake ends
	// tlsc is the TLS connection while a shutdown may close it with
	// close_notify; it is cleared when a reset or a protocol error drops the
	// connection without one. Serve's shutdown goroutine reads it.
	tlsc atomic.Pointer[tls.Conn]
	// wmu is held around each reply write, and by a shutdown's close, so the
	// close never lands inside a Write: crypto/tls skips close_notify then and
	// sends a bare FIN. The shutdown bounds a stuck write by a write deadline
	// first (closeTLSAtShutdown). It also guards c and dropped against the
	// lanes' writes.
	wmu sync.Mutex
	// dropped is set when the connection is to end without another byte
	// written: a reset, a protocol error, a lane's panic. A lane's reply
	// after it is not written: over TLS c is by then the TCP connection
	// beneath, and a reply on it would be cleartext.
	dropped  bool
	src      netip.Addr
	dev      admission.Resolved
	admitted bool
	refused  bool // in inventory, and admission refused it (spec §10)
	keys     keyring.Set

	version int  // 0 until the first packet validates; then the only version this connection uses
	single  bool // the first packet asked to keep the connection open, or port49 offered it (ruling 20)
	offered bool // port49 alone opened it single-connect; counted in offers while it is open
	offers  *offers
	// smu guards sessions: on a single-connect connection the lanes of
	// different sessions run at once (lanes.go).
	smu      sync.Mutex
	sessions map[uint32]*authen.Session
	lanes    *lanes
}

// headerLength is the header's length for a record, or nil to leave the
// field out. A login packet's body is a fixed size plus what the person typed,
// so its length gives the length of a password: on an authentication packet it
// is kept only above wire.MaxBodyLen, which no password explains, whatever the
// diagnosis (spec §10).
func headerLength(h wire.Header) *uint32 {
	if h.Type == wire.TypeAuthen && h.Length <= wire.MaxBodyLen {
		return nil
	}
	n := h.Length
	return &n
}

// unvalidated records a packet no accepted key validated. It carries the
// cleartext header fields and the source, never the body, which at this point
// is either not ours or not decodable, and no hash of it: the pad that hides
// the body is made from the key and header fields in the same record, so
// whoever has the device's key could test guesses of a password against the
// hash (spec §10).
func (s *conn) unvalidated(h wire.Header, diag keyring.Diagnosis, version int) {
	rec := decision.Record{TS: s.d.Now(), Event: decision.EventUnvalidated, Unvalidated: &decision.Unvalidated{
		Source: s.src.String(), Diagnosis: string(diag), KeyRef: s.dev.KeyRef, Version: version,
		Type: uint8(h.Type), SeqNo: h.SeqNo, SessionID: h.SessionID, Length: headerLength(h),
		Transport: s.transportName()}}
	if s.d.TLS != nil {
		rec.Device = s.deviceBlock()
	}
	s.d.Log.Emit(rec)
	s.d.Metrics.Unvalidated.WithLabelValues(string(diag)).Inc()
}

// quarantine records a packet from a quarantined device: the header's
// cleartext fields, the source and the device, and the reason
// device_quarantined (spec §5.7, §10). No body was read.
func (s *conn) quarantine(h wire.Header) {
	s.d.Log.Emit(decision.Record{TS: s.d.Now(), Event: decision.EventUnvalidated, Reason: decision.DeviceQuarantined,
		Device: s.deviceBlock(),
		Unvalidated: &decision.Unvalidated{Source: s.src.String(), Diagnosis: string(keyring.DiagDeviceQuarantined),
			KeyRef: s.dev.KeyRef, Type: uint8(h.Type), SeqNo: h.SeqNo, SessionID: h.SessionID, Length: headerLength(h),
			Transport: s.transportName()}})
	s.d.Metrics.Unvalidated.WithLabelValues(string(keyring.DiagDeviceQuarantined)).Inc()
}

// refusedAdmission records a packet from a device the inventory names and
// admission refuses: no key group admits it, two tie on it, or its key_ref is
// one port49d holds no key for. Nothing is read past the header and there is
// no strike (spec §10); decline closes the connection. The fault is port49's
// configuration, not the device's, so the device falls to its local method at
// once, as for a quarantine; the start line and `port49 policy test` say why.
func (s *conn) refusedAdmission(h wire.Header) {
	s.d.Log.Emit(decision.Record{TS: s.d.Now(), Event: decision.EventUnvalidated,
		Device: s.deviceBlock(),
		Unvalidated: &decision.Unvalidated{Source: s.src.String(), Diagnosis: string(keyring.DiagAdmissionRefused),
			KeyRef: s.dev.KeyRef, Type: uint8(h.Type), SeqNo: h.SeqNo, SessionID: h.SessionID, Length: headerLength(h),
			Transport: s.transportName()}})
	s.d.Metrics.Unvalidated.WithLabelValues(string(keyring.DiagAdmissionRefused)).Inc()
}

// readmitted asks admission in force about this connection's source at the
// time of this packet, so a reload that refuses, removes, renames, re-keys,
// re-platforms or re-transports the device ends its open connections rather
// than leaving them on the admission they began with: a busy single-connect connection resets
// its idle timer on every packet and so has no end (spec §10). A platform or
// `based_on:` change counts: the connection would be denied
// blob_platform_mismatch at every command, and its records redacted under a
// platform no longer in force. It returns the diagnosis naming why, or ""
// while the connection's admission still holds. On the RFC 9887 listener a
// change to the device's addresses also withdraws it: its certificate may
// have named it by an address it no longer has, and its next handshake is
// judged against the record in force (decision 50 ruling 6). On 49 an
// address change is not a withdrawal.
func (s *conn) readmitted() keyring.Diagnosis {
	now, found := s.d.Admission.Lookup(s.src)
	switch {
	case !found:
		return keyring.DiagUnadmittedSource
	case now.Refused != "":
		return keyring.DiagAdmissionRefused
	case now.Device.Name != s.dev.Device.Name || now.KeyRef != s.dev.KeyRef ||
		now.Device.Platform != s.dev.Device.Platform || now.WirePlatform != s.dev.WirePlatform ||
		now.Device.EffectiveTransport() != s.dev.Device.EffectiveTransport() ||
		(s.tls != nil && !sameAddresses(now.Device.Addresses, s.dev.Device.Addresses)):
		return keyring.DiagAdmissionWithdrawn
	}
	return ""
}

// sameAddresses compares two address lists as sets: a reload that only
// reorders a device's addresses changes nothing (inventory diff says none).
func sameAddresses(a, b []netip.Addr) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			return false
		}
	}
	return true
}

// admissionWithdrawn records a packet on a connection whose admission a
// reload withdrew and closes it with a reset, with nothing read past the
// header and no strike: the change is port49d's, not the device's. The
// record names the device and key_ref the connection was admitted as, and
// device_unknown, since that admission is no longer one port49d knows (spec
// §5.7). A reload that refused or removed the device also opens a decline
// window (decline), as a refusal does. How a device takes this reset is
// unmeasured (L29).
func (s *conn) admissionWithdrawn(h wire.Header, diag keyring.Diagnosis) {
	s.d.Log.Emit(decision.Record{TS: s.d.Now(), Event: decision.EventUnvalidated, Reason: decision.DeviceUnknown,
		Device: s.deviceBlock(),
		Unvalidated: &decision.Unvalidated{Source: s.src.String(), Diagnosis: string(diag), KeyRef: s.dev.KeyRef,
			Version: s.version, Type: uint8(h.Type), SeqNo: h.SeqNo, SessionID: h.SessionID, Length: headerLength(h),
			Transport: s.transportName()}})
	s.d.Metrics.Unvalidated.WithLabelValues(string(diag)).Inc()
	s.d.Metrics.ConnectionEvents.WithLabelValues("admission_closed").Inc()
	if diag == keyring.DiagAdmissionWithdrawn {
		// Renamed, re-keyed or re-platformed: still admitted, so its next
		// connection is served and there is nothing to decline.
		s.reset()
		return
	}
	s.decline()
}

// quarantined asks the policy about this connection's device at the time of
// this packet, so a single-connection session opened before a grant's expiry
// is closed from it, and one opened during a quarantine is served once it ends.
func (s *conn) quarantined() bool {
	if !s.admitted || s.d.Quarantined == nil {
		return false
	}
	_, ok := s.d.Quarantined(s.dev.Device.Name, s.d.Now())
	return ok
}

// backoff holds the connection for the limiter's per-source delay before it is
// closed, so a source that floods malformed packets pays a growing cost while
// every other source is untouched. It is cancellable so shutdown is not stuck
// behind it. event is the ConnectionEvents label.
func (s *conn) backoff(ctx context.Context, event string) {
	d := s.d.Limits.Malformed(s.src)
	s.d.Metrics.ConnectionEvents.WithLabelValues(event).Inc()
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// reset makes c's close a TCP reset rather than a FIN. On a server's FIN the
// C8000V waits out its own timeout before it falls to local; a reset it acts
// on at once (tests/lab/results/L28-fin-cisco_iosxe.md, L28-cisco_iosxe.md).
func reset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
}

// reset ends the connection with a TCP reset. A TLS connection is
// abandoned, not closed: no close_notify goes out before the reset (L73 has
// not measured what a device does with one).
func (s *conn) reset() {
	s.drop()
	reset(s.raw)
}

// drop marks the connection to end without another byte written and
// abandons a TLS connection for the TCP one beneath, so the close sends no
// close_notify. Only the read loop calls it: it alone reads c unlocked.
func (s *conn) drop() {
	s.tlsc.Store(nil)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.dropped = true
	s.c = s.raw
}

// halt stops every later reply write without touching c: a lane's way to
// drop the connection, since the read loop may be reading c.
func (s *conn) halt() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.dropped = true
}

// keyMiss closes a connection whose packet no accepted key validates — a
// first packet, or one past its version's retire_after — as L28 branch H
// does: the record, a strike, and a reset at once, never a silent hold. The
// next connection inside the strike's backoff is refused at Accept.
func (s *conn) keyMiss(h wire.Header, diag keyring.Diagnosis, version int) {
	s.unvalidated(h, diag, version)
	s.d.Limits.Malformed(s.src)
	s.reset()
	s.d.Metrics.ConnectionEvents.WithLabelValues("key_miss_closed").Inc()
}

// unadmitted closes a connection from a source the inventory does not name
// the way keyMiss closes a key miss (L28 branch H): the record, a strike, and
// a reset at once, never a hold for the backoff. The strike's backoff then
// refuses the source's next connections at Accept, before the device writes.
// With single-connection on, IOS-XE and NX-OS wait out their 5 s timeout
// after a reset that follows their request, and fall to their local method at
// once after one that comes before it (spec §15 L31).
func (s *conn) unadmitted(h wire.Header) {
	if !s.strangerStruck() {
		return
	}
	s.unvalidated(h, keyring.DiagUnadmittedSource, 0)
	s.reset()
	s.d.Metrics.ConnectionEvents.WithLabelValues("unadmitted_source").Inc()
}

// strangerStruck strikes a source the inventory does not name and says
// whether the caller writes its record. One that was open when its address was
// struck is reset with no second record (one record per back-off), and one the
// table of strikes has no room for is reset with none and counted.
func (s *conn) strangerStruck() bool {
	switch s.d.Limits.Stranger(s.src) {
	case limits.StrikeAgain:
		s.reset()
		s.d.Metrics.ConnectionEvents.WithLabelValues("held_refused").Inc()
		return false
	case limits.StrikeFull:
		s.reset()
		s.d.Metrics.ConnectionEvents.WithLabelValues("unadmitted_shed").Inc()
		if line := s.d.Slots.ShedStrangerTable(s.d.Limits.MalformedWindow()); line != "" {
			log.Print(line)
		}
		return false
	}
	return true
}

// decline closes a connection port49d declines through no fault of the
// device's: admission refuses it, it is quarantined, or a reload refused or
// removed it. The close is a key miss's without the strike: a reset at once,
// and a window in which the source's next connections are refused at Accept,
// before the device writes (spec §10, "A declined source is refused at
// Accept"; §15 L31). The caller has written the record. The window is
// opened before the reset, so it is in force by the time the device sees the
// reset.
func (s *conn) decline() {
	s.d.Limits.Decline(s.src)
	s.reset()
}

// protocolError closes a connection whose key validated but whose packet
// port49 cannot answer: a CONTINUE naming a session this connection never
// started, a seq_no of 255, or more unfinished sessions than maxLiveSessions
// holds (spec §10, "malformed after validation"). A real device is failing a
// real login here, and the strike counter rightly carries no device label, so
// without a record nothing at all says which device it was.
//
// The bytes in hand here are cleartext that may include a credential, and the
// record carries header fields only.
func (s *conn) protocolError(ctx context.Context, h wire.Header) {
	// A TLS connection is dropped without close_notify, as a reset's is,
	// and that holds for a shutdown during the backoff too: the handle is
	// cleared before the record and the hold, not after them. No lane writes
	// a reply after it either.
	s.drop()
	s.unvalidated(h, keyring.DiagMalformedAfterValidation, s.version)
	s.backoff(ctx, "malformed_backoff")
}

// badTLSHeader holds the backoff for a header on the RFC 9887 listener that
// fails ValidateTLS for a reason other than the obfuscated flag. As in
// protocolError, the TLS handle is dropped before the hold, so a shutdown
// during it sends no close_notify either.
func (s *conn) badTLSHeader(ctx context.Context, h wire.Header) {
	s.drop()
	s.unvalidated(h, keyring.DiagNotTACACS, 0)
	s.backoff(ctx, "malformed_backoff")
}

func (s *conn) serve(ctx context.Context) {
	// s.c becomes the TLS connection after a handshake: Close it as it is
	// then, so a TLS peer gets close_notify. An offer is released first, so
	// a device that reconnects the moment it sees the close is not counted
	// against the connection it just lost (decision 50 ruling 20). Every
	// session's lane has ended by the time serve returns (endLanes).
	defer func() {
		if s.offered {
			s.offered = false
			s.offers.close(s.src)
		}
		s.endLanes()
	}()
	if s.d.TLS != nil && !s.startTLS(ctx) {
		return
	}
	for {
		// The deadline is wall-clock I/O, so it uses the real clock even when a
		// test injects Deps.Now for record timestamps.
		deadline := s.d.IdleTimeout
		if (!s.admitted || s.mismatch) && deadline > unadmittedHeaderDeadline {
			deadline = unadmittedHeaderDeadline
		}
		if err := s.c.SetReadDeadline(time.Now().Add(deadline)); err != nil {
			return
		}
		// Asked after the deadline is set: a lane's abort sets one in the
		// past, and this must not miss an abort that came before it.
		if s.aborted(ctx) {
			return
		}
		hb := make([]byte, wire.HeaderLen)
		if n, err := io.ReadFull(s.c, hb); err != nil {
			if s.aborted(ctx) {
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				// A connection still owing a reply is not idle: a session in
				// its failure delay may outlast a short idle_timeout.
				if n == 0 && s.lanes.busy() {
					continue
				}
				s.d.Metrics.ConnectionEvents.WithLabelValues("idle_closed").Inc()
			}
			return
		}
		h, err := wire.DecodeHeader(hb)
		if err != nil {
			return // unreachable: ReadFull delivered exactly HeaderLen bytes
		}

		// An unadmitted source never costs more than one header read: no body is
		// read, no key is tried, nothing is decoded. Counted separately from
		// malformed_backoff so an operator can tell "unknown device" from
		// "known device sending garbage" at a glance.
		if !s.admitted {
			if s.refused {
				s.refusedAdmission(h)
				s.decline()
				return
			}
			s.unadmitted(h)
			return
		}

		if diag := s.readmitted(); diag != "" {
			s.admissionWithdrawn(h, diag)
			return
		}

		// An admitted device on the RFC 8907 listener whose transport is tls:
		// startTLS ended the converse case before any byte (spec §13 decision
		// 50 ruling 4). Nothing past the header is read, and the fault is
		// configuration, not the device's, so it is declined, not struck.
		if s.mismatch {
			s.transportMismatch(h)
			s.decline()
			return
		}

		// A quarantined device gets silence, not FAIL (spec §10; §13 decision
		// 20): one header read, nothing decrypted, no reply, so the device
		// declares the server dead and falls to its local method exactly as in
		// an outage. A server that stays silent costs the device ~5 s per
		// command on IOS-XE, EOS and NX-OS (tests/lab/results/L4-error-*.md),
		// so the close is a reset at once. With single-connection on, IOS-XE
		// and NX-OS also wait out that timeout after a reset that follows their
		// request, unless the retry is refused at Accept, so the close opens a
		// decline window. With it, break-glass on a quarantined Cisco device
		// took 1.78 s on the C8000V and 2.61 s on the N9Kv, against a key
		// miss's 1.28 s and 2.61 s, where it took 16-21 s before (spec §15 L31,
		// tests/lab/results/L31-cisco_*.md). The device is not suspect, so it
		// takes no strike, and its connections inside the window are counted,
		// not recorded.
		if s.quarantined() {
			s.quarantine(h)
			s.decline()
			return
		}

		// On the RFC 9887 listener every packet is judged again against the
		// material in force now (ruling 9), before its body is read.
		if s.tls != nil && !s.recheckTLS(h) {
			return
		}

		// Header checks come before anything that would touch the body. On
		// the RFC 8907 listener an unencrypted packet is refused without its
		// cleartext ever being read; on the RFC 9887 listener the flag is
		// required, and one without it is answered ERROR (RFC 9887 §4).
		if s.tls != nil {
			if err := h.ValidateTLS(); err != nil {
				if errors.Is(err, wire.ErrObfuscatedOverTLS) {
					s.obfuscatedOverTLS(h)
					return
				}
				s.badTLSHeader(ctx, h)
				return
			}
		} else if err := h.Validate(); err != nil {
			diag := keyring.DiagNotTACACS
			if errors.Is(err, wire.ErrUnencrypted) {
				diag = keyring.DiagUnencrypted
			}
			s.unvalidated(h, diag, 0)
			s.backoff(ctx, "malformed_backoff")
			return
		}

		raw := make([]byte, h.Length) // a Validate has already bounded Length at wire.MaxBodyLen
		if _, err := io.ReadFull(s.c, raw); err != nil {
			if s.aborted(ctx) {
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				s.d.Metrics.ConnectionEvents.WithLabelValues("idle_closed").Inc()
			}
			return
		}

		body := raw
		if s.tls != nil {
			// No key over TLS (RFC 9887 §4): the first packet's
			// single-connect flag decides, as the first validated one does on
			// 49, and no later packet's flag changes it (RFC 8907 §4.3). A
			// device whose wire platform has the fact is offered the mode
			// even unasked, as RFC 8907 §4.3 allows: NX-OS 10.6 pipelines
			// a request behind an accounting record, and a close after one
			// session loses it (decision 50 ruling 20). Every packet still
			// passes admission, the quarantine and the TLS recheck above.
			if !s.tls.started {
				s.tls.started = true
				asked := h.Flags&wire.FlagSingleConnect != 0
				s.single = asked || platform.TLSServerSingleConnect(wirePlatform(s.dev))
				if s.single && !asked {
					s.offered = true
					s.offers.open(s.src)
				}
			}
		} else {
			var ok bool
			if body, ok = s.deobfuscate(ctx, h, raw); !ok {
				return
			}
		}

		if h.SeqNo == 255 {
			// RFC 8907: seq_no wraps after 255, and the reply would need
			// seq_no 256, which does not fit a uint8. The session must be
			// restarted, not continued, so this sends nothing and closes.
			s.smu.Lock()
			delete(s.sessions, h.SessionID)
			s.smu.Unlock()
			s.protocolError(ctx, h)
			return
		}

		// The reply is obfuscated with the version that validated the
		// request, read now: the key set is read again at the next packet.
		var secret []byte
		if s.tls == nil {
			secret = s.keys.Secret(s.version)
		}
		arrived := time.Now()
		if s.single {
			// Sessions on one connection are answered at once, each in its
			// own lane, so one session's failure delay or slow store does not
			// hold another's reply past the device's timeout (decision 59).
			if !s.enqueue(ctx, job{h: h, body: body, secret: secret, arrived: arrived}) {
				s.aborted(ctx)
				return
			}
			continue
		}

		// An inline packet holds a lanes slot from dispatch to the end of
		// its write, as a lane's does, so a shutdown close waits for its
		// reply too (awaitOwedReplies; decision 59 ruling 4). The read loop
		// is the only holder here, so the slot never blocks.
		s.lanes.slots <- struct{}{}
		reply, done, protoErr := s.dispatch(ctx, h, body, arrived)
		if protoErr {
			// The key validated, so this is a real device speaking a sequence
			// port49 cannot answer. There is no reply that would help it; count
			// the strike and hang up. The slot is freed only after the drop is
			// marked, or a shutdown close could see nothing owed and nothing
			// dropped in between, and send close_notify on a dropped
			// connection. The backoff in protocolError ends at once on shutdown.
			s.protocolError(ctx, h)
			<-s.lanes.slots
			return
		}
		wrote := reply == nil || s.write(h, reply, secret)
		<-s.lanes.slots
		if !wrote {
			return
		}
		if done && !s.single {
			return
		}
	}
}

// deobfuscate turns the packet body into cleartext. The first packet decides
// which key version this connection speaks; every later packet is held to that
// one, so a device cannot walk the keyring packet by packet. Each packet is
// judged at its own time: a connection opened before its version's
// retire_after is refused at the first packet past it, so holding a
// connection open never extends a key's life; and the key set in force is read
// again at every later packet, so a reload that retires or removes the
// connection's version ends it without a strike.
func (s *conn) deobfuscate(ctx context.Context, h wire.Header, obf []byte) ([]byte, bool) {
	if s.version == 0 {
		// The first packet is judged against the key set in force now, never the
		// one this connection was accepted with: a reload may have withdrawn a
		// version since, often because its key leaked. The Accept-time set only
		// classifies a miss below (re-review 6, Task 7 ruling).
		accepted := s.keys
		s.keys = s.d.keysFor(s.dev.KeyRef)
		r := s.keys.Resolve(h, obf, s.d.Now())
		if r.Diagnosis != keyring.DiagValidated {
			if w := accepted.Resolve(h, obf, s.d.Now()); w.Diagnosis == keyring.DiagValidated {
				// It would have validated under a version the reload took out
				// of service: port49d's change, not the device's. As a withdrawal
				// mid-connection: the record, the count, a reset, no strike.
				s.keyValidation(w.Version, keyring.DiagMatchesRetired)
				s.unvalidated(h, keyring.DiagMatchesRetired, w.Version)
				s.reset()
				return nil, false
			}
		}
		s.keyValidation(r.Version, r.Diagnosis)
		if r.Diagnosis != keyring.DiagValidated {
			// A retired version identifies the sender in the record and nothing
			// more: no admission, no reply. The strike is counted, and the next
			// connection inside its backoff is refused at Accept; this one is
			// closed at once with a reset, never held silent (L28 branch H).
			s.keyMiss(h, r.Diagnosis, r.Version)
			return nil, false
		}
		s.version = r.Version
		s.keySeen(r.Version)
		if h.Flags&wire.FlagSingleConnect != 0 {
			s.single = true
		}
		return r.Body, true
	}
	// The key set in force for this device, read again at every packet: a
	// reload that retired or removed the version this connection speaks ends
	// it here, wherever the packet comes in the connection's life (decision 53
	// ruling 4). An absent key_ref is a removed version.
	s.keys = s.d.keysFor(s.dev.KeyRef)
	if s.withdrawnByReload(s.d.Now()) {
		// port49d's change, not the device's: one record and a reset, with no
		// strike, as every reload's withdrawal is (spec §10, "How a daemon
		// refreshes its snapshot"). The device is still admitted, so there is
		// no decline window either: its next connection is served, on the new
		// version or struck then for the old one.
		s.keyValidation(s.version, keyring.DiagMatchesRetired)
		s.unvalidated(h, keyring.DiagMatchesRetired, s.version)
		s.reset()
		return nil, false
	}
	if s.pastDate(s.d.Now()) {
		// matches_retired here means the connection's version is past its
		// retire_after; this packet is not trial-decrypted, since nothing it
		// could say would change the answer (spec §10). It is closed as a
		// first-packet miss is: struck, and reset at once.
		s.keyValidation(s.version, keyring.DiagMatchesRetired)
		s.keyMiss(h, keyring.DiagMatchesRetired, s.version)
		return nil, false
	}
	body := wire.Obfuscate(h, s.keys.Secret(s.version), obf)
	if !keyring.Validates(h, body) {
		s.unvalidated(h, keyring.DiagMalformedAfterValidation, s.version)
		s.backoff(ctx, "malformed_backoff")
		return nil, false
	}
	s.keySeen(s.version)
	return body, true
}

// keySeen marks that a packet from this device was opened by version.
func (s *conn) keySeen(version int) {
	if s.d.KeySeen != nil {
		s.d.KeySeen(s.dev.Device.Name, s.keys.Ref, version, s.src)
	}
}

// withdrawnByReload reports whether a reload took the version this
// connection validated under out of service: removed it, or listed it as
// retired before its retire_after passed. A version past its date is
// pastDate's, and struck.
func (s *conn) withdrawnByReload(now time.Time) bool {
	for _, v := range s.keys.Versions {
		if v.Number == s.version {
			return v.Retired && (v.RetireAt.IsZero() || now.Before(v.RetireAt))
		}
	}
	return true
}

// pastDate reports whether the version this connection validated under has
// been retired since, by its retire_after passing.
func (s *conn) pastDate(now time.Time) bool {
	for i, v := range s.keys.Versions {
		if v.Number == s.version {
			return s.keys.State(i, now) == "retired"
		}
	}
	return true
}

// write sends one reply, obfuscated with the version that validated the request.
// While the connection is single-connect every reply carries the flag, an
// offered one's too: that is the form NX-OS's reuse was measured under, and
// RFC 8907 §4.3 has both sides ignore the flag after the second packet
// (decision 50 ruling 20). secret is the request's key version's, read when
// the request was; nil over TLS. A lane calls it too: the whole reply goes out
// in one Write under wmu, so replies of sessions answered at once never
// interleave, and none is written once the connection is dropped.
func (s *conn) write(h wire.Header, body, secret []byte) bool {
	flags := uint8(0)
	if s.single {
		flags = wire.FlagSingleConnect
	}
	out := body
	if s.tls != nil {
		flags |= wire.FlagUnencrypted // every reply over TLS (RFC 9887 §4)
	}
	rh := wire.Header{MajorVersion: h.MajorVersion, MinorVersion: h.MinorVersion, Type: h.Type, SeqNo: h.SeqNo + 1,
		Flags: flags, SessionID: h.SessionID, Length: uint32(len(body))}
	if s.tls == nil {
		out = wire.Obfuscate(rh, secret, body)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.dropped {
		return false
	}
	// A write that fails drops the connection: part of this frame may be on
	// the wire, so a later reply would be misframed, and a peer that stopped
	// reading must cost one write timeout, not one per lane owing a reply.
	if err := s.c.SetWriteDeadline(time.Now().Add(s.d.IdleTimeout)); err != nil {
		s.dropped = true
		return false
	}
	if _, err := s.c.Write(append(rh.Encode(), out...)); err != nil {
		s.dropped = true
		return false
	}
	return true
}

// dispatch runs one packet through the right handler and returns the reply
// body. done reports whether the session on this connection has finished;
// protoErr reports a packet this connection cannot answer at all, which closes
// it without a reply. arrived is when the packet's body was read.
func (s *conn) dispatch(ctx context.Context, h wire.Header, body []byte, arrived time.Time) (reply []byte, done, protoErr bool) {
	// The failure delay keeps the server's context and counts from the
	// packet's arrival (authen.DelayContext), even if it waited for a lane:
	// the deadline is for the store, never the brute-force delay (re-check N1).
	delay := ctx
	if s.d.PacketDeadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.d.PacketDeadline)
		defer cancel()
	}
	ctx = authen.WithDelayContext(ctx, delay, arrived)
	peer := authen.Peer{NAS: s.dev.Device.Name, NASAddr: s.src.String(), Platform: s.dev.Device.Platform,
		KeyRef: s.dev.KeyRef, KeyVersion: s.version, WirePlatform: s.dev.WirePlatform}
	if s.tls != nil {
		peer.Transport, peer.CertFingerprint = admission.TransportTLS, s.tls.certFingerprint
	}
	start := s.d.Now()
	defer func() { s.d.Metrics.Latency.WithLabelValues(exchange(h.Type)).Observe(s.d.Now().Sub(start).Seconds()) }()

	switch h.Type {
	case wire.TypeAuthen:
		return s.authenticate(ctx, h, body, peer)
	case wire.TypeAuthor:
		// Authorization is one request and one response (RFC 8907 §4.1: a
		// client's first packet is seq_no 1, and these exchanges have no
		// second): any seq_no but 1 is a packet this exchange cannot answer.
		if h.SeqNo != 1 {
			return nil, true, true
		}
		p, err := wire.DecodeAuthorRequest(body)
		if err != nil {
			return nil, true, true
		}
		resp := s.d.Author.Handle(ctx, peer, p)
		s.d.Metrics.Requests.WithLabelValues("author", authorOutcome(resp.Status)).Inc()
		return resp.Encode(), true, false
	case wire.TypeAcct:
		if h.SeqNo != 1 { // one request, one reply, like authorization
			return nil, true, true
		}
		p, err := wire.DecodeAcctRequest(body)
		if err != nil {
			return nil, true, true
		}
		// acct.Handle counts its own request metric.
		return s.d.Acct.Handle(ctx, peer, p).Encode(), true, false
	}
	return nil, true, true // unreachable: Validate rejected every other type
}

func (s *conn) authenticate(ctx context.Context, h wire.Header, body []byte, peer authen.Peer) (reply []byte, done, protoErr bool) {
	if h.SeqNo == 1 {
		p, err := wire.DecodeAuthenStart(body)
		if err != nil {
			return nil, true, true
		}
		s.smu.Lock()
		if len(s.sessions) >= maxLiveSessions {
			s.smu.Unlock()
			return nil, true, true
		}
		sess := s.d.Authen.NewSession(peer)
		s.sessions[h.SessionID] = sess // a START on a live session_id starts it over
		s.smu.Unlock()
		r, fin := sess.Start(ctx, p)
		return s.finish(h, r, fin)
	}
	s.smu.Lock()
	sess, ok := s.sessions[h.SessionID]
	s.smu.Unlock()
	if !ok {
		// A CONTINUE for a session_id this connection never started, or one that
		// already finished: there is nothing to continue.
		return nil, true, true
	}
	p, err := wire.DecodeAuthenContinue(body)
	if err != nil {
		return nil, true, true
	}
	r, fin := sess.Continue(ctx, p)
	return s.finish(h, r, fin)
}

// finish applies a Session's reply to the connection: it drops a finished
// session from the map and honours the "send nothing" reply (a zero Status with
// done set, which is how the session layer reports a client ABORT).
func (s *conn) finish(h wire.Header, r wire.AuthenReply, done bool) (reply []byte, fin, protoErr bool) {
	if done {
		s.smu.Lock()
		delete(s.sessions, h.SessionID)
		s.smu.Unlock()
	}
	if done && r.Status == 0 {
		return nil, true, false
	}
	if done {
		s.d.Metrics.Requests.WithLabelValues("authen", authenOutcome(r.Status)).Inc()
	}
	return r.Encode(), done, false
}

func exchange(t wire.Type) string {
	switch t {
	case wire.TypeAuthen:
		return "authen"
	case wire.TypeAuthor:
		return "author"
	}
	return "acct"
}

func authenOutcome(status uint8) string {
	switch status {
	case wire.AuthenStatusPass:
		return "pass"
	case wire.AuthenStatusError:
		return "error"
	default:
		return "fail"
	}
}

func authorOutcome(status uint8) string {
	switch status {
	case wire.AuthorStatusPassAdd, wire.AuthorStatusPassRepl:
		return "pass"
	case wire.AuthorStatusError:
		return "error"
	default:
		return "fail"
	}
}

// shutdownWriteBound is how long a shutdown waits for a reply write already
// under way before it closes a TLS connection over it: a device that stopped
// reading must not hold the shutdown.
const shutdownWriteBound = 2 * time.Second

// awaitOwedReplies is the first step of both shutdown closes, TLS and plain
// (decision 59 rulings 3 and 4: any close other than a drop waits for owed
// replies). Shutdown cancels a failure delay, so a refused session's FAIL is
// owed at once, but its lane wakes after the closing goroutine does, and a
// close that won first left the FAIL unwritten (issue #100). The wait polls
// lanes.busy (a slot is held from the read until the reply is written)
// rather than lanes.wg: a wait on the WaitGroup cannot be timed out, and a
// late enqueue would add to it while it is waited on. until is the same
// shutdownWriteBound deadline the close runs under, so a lane stuck in the
// store or a peer that stopped reading cannot hold the shutdown. A dropped
// connection skips the wait: nothing is written after a drop. An inline
// connection holds a slot around its dispatch and write too (the read loop),
// so it is covered the same way. s.lanes is made
// with the conn, before the shutdown goroutine exists.
func (s *conn) awaitOwedReplies(until time.Time) {
	for s.lanes.busy() && time.Now().Before(until) {
		_ = s.raw.SetWriteDeadline(until) // a stuck write breaks at the bound, so the Lock below ends
		s.wmu.Lock()
		dropped := s.dropped
		s.wmu.Unlock()
		if dropped || s.lanes.stopped() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// stopped reports whether a lane aborted the connection. Every abort ends in
// a drop, but the read loop's drop (dropped, the TLS handle) lands after the
// aborting lane frees its slot, so a close that sees busy go false cannot
// trust dropped yet: stop is closed before the slot frees, and is the sign.
func (l *lanes) stopped() bool {
	select {
	case <-l.stop:
		return true
	default:
		return false
	}
}

// closePlainAtShutdown closes a plain TCP connection at shutdown once its
// owed replies are written, bounded as closeTLSAtShutdown is.
func (s *conn) closePlainAtShutdown() {
	s.awaitOwedReplies(time.Now().Add(shutdownWriteBound))
	_ = s.raw.Close() // raw is the TCP connection; s.c is guarded by wmu and may be swapped
}

// closeTLSAtShutdown closes the TLS connection with close_notify after any
// reply write in flight has finished. A write that does not finish within
// shutdownWriteBound (a peer that stopped reading, its send buffer full) is
// broken by a write deadline on the TCP connection beneath, re-applied while
// the lock is awaited so a write that starts meanwhile cannot lengthen it.
//
// It first waits for the lanes' owed replies (awaitOwedReplies).
func (s *conn) closeTLSAtShutdown(tc *tls.Conn) {
	until := time.Now().Add(shutdownWriteBound)
	s.awaitOwedReplies(until)
	for !s.wmu.TryLock() {
		_ = s.raw.SetWriteDeadline(until)
		time.Sleep(2 * time.Millisecond)
	}
	defer s.wmu.Unlock()
	if s.dropped || s.lanes.stopped() {
		// A drop, or one on its way: no close_notify after it.
		_ = s.raw.Close()
		return
	}
	_ = s.raw.SetWriteDeadline(until)
	// crypto/tls sets its own 5s deadline for the alert's write, which a full
	// send buffer would wait out; so the close runs apart, and the TCP
	// connection is closed under it if it outlasts the bound.
	closed := make(chan struct{})
	go func() { tc.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(max(time.Until(until), 100*time.Millisecond)):
		_ = s.raw.Close()
		<-closed
	}
}

// keyValidation counts one key validation outcome under the labels
// Metrics.KeyLabels gives the device's key_ref: a key one device holds is
// never a label.
func (s *conn) keyValidation(version int, outcome keyring.Diagnosis) {
	s.d.Metrics.CountKeyValidation(s.dev.KeyRef, version, string(outcome))
}
