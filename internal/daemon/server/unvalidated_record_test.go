package server

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/keyring"
	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
)

// A record for a packet no key could open holds the header and the source,
// and nothing derived from the body: not the bytes, and not a hash of them. A
// hash of a password-bearing body lets whoever has the device's key and the
// log test guesses offline. requireHeaderOnly asserts every value of the
// record against what the test sent, so a hash, a copy or a part of the body
// fails under any field name, in any encoding, and a field that should be
// absent fails when it is there.

// wantRecord is what an unvalidated record must say about the packet sent.
// length is the body length on the wire; the record keeps it only where the
// spec allows (see lengthKept). Optional fields are absent unless set here.
type wantRecord struct {
	diag       string
	typ        wire.Type
	seq        uint8
	sid        uint32
	length     uint32
	keyRef     string
	version    int
	transport  string
	detail     string
	tlsOutcome string
}

// lengthKept is the spec's rule: an authentication packet's record leaves the
// length out (it gives a password's length), unless it is too large to be
// TACACS+ and so cannot be a password's.
func (w wantRecord) lengthKept() bool { return w.typ != wire.TypeAuthen || w.length > wire.MaxBodyLen }

var (
	longHex       = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
	certHashField = regexp.MustCompile(`"cert_fingerprint":"sha256:[0-9a-fA-F]*"`)
)

// printableRuns returns each run of 6 or more printable ASCII bytes in b, so a
// password inside a larger binary body is looked for on its own.
func printableRuns(b []byte) [][]byte {
	var runs [][]byte
	start := -1
	for i := 0; i <= len(b); i++ {
		if i < len(b) && b[i] >= 0x20 && b[i] <= 0x7e && b[i] != '"' && b[i] != '\\' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 6 {
			runs = append(runs, b[start:i])
		}
		start = -1
	}
	return runs
}

// requireHeaderOnly fails unless the log has an unvalidated record for w.diag
// whose fields are exactly the header fields the test sent, with the optional
// ones absent unless w sets them, and the log holds no hash-like value and no
// form of any body in bodies: the whole body, and each of its printable runs,
// raw, hex and base64.
func requireHeaderOnly(t *testing.T, log *syncBuffer, w wantRecord, bodies ...[]byte) {
	t.Helper()
	var seen int
	for _, r := range log.records(t) {
		u, _ := r["unvalidated"].(map[string]any)
		if u == nil || u["diagnosis"] != w.diag {
			continue
		}
		seen++
		want := map[string]any{"source": "127.0.0.1", "diagnosis": w.diag, "type": float64(w.typ),
			"seq_no": float64(w.seq), "session_id": float64(w.sid)}
		if w.lengthKept() {
			want["length"] = float64(w.length)
		}
		if w.keyRef != "" {
			want["key_ref"] = w.keyRef
		}
		if w.version != 0 {
			want["version"] = float64(w.version)
		}
		if w.transport != "" {
			want["transport"] = w.transport
		}
		if w.detail != "" {
			want["detail"] = w.detail
		}
		if w.tlsOutcome != "" {
			want["tls_outcome"] = w.tlsOutcome
		}
		for k, v := range u {
			if wv, ok := want[k]; !ok || wv != v {
				t.Fatalf("unvalidated.%s is %v; the packet sent allows only %v: %v", k, v, want[k], u)
			}
		}
		for k := range want {
			if _, ok := u[k]; !ok {
				t.Fatalf("unvalidated.%s is missing: %v", k, u)
			}
		}
	}
	if seen == 0 {
		t.Fatalf("no %s record: %s", w.diag, log.String())
	}
	text := certHashField.ReplaceAllString(log.String(), "")
	if m := longHex.FindString(text); m != "" {
		t.Fatalf("the log holds a hash-like value %q: %s", m, log.String())
	}
	for _, b := range bodies {
		parts := append([][]byte{b}, printableRuns(b)...)
		for _, p := range parts {
			for name, form := range map[string][]byte{
				"raw": p, "hex": []byte(hex.EncodeToString(p)), "base64": []byte(base64.StdEncoding.EncodeToString(p)),
				"base64url": []byte(base64.URLEncoding.EncodeToString(p)), "base64raw": []byte(base64.RawStdEncoding.EncodeToString(p)),
			} {
				if len(form) > 0 && strings.Contains(text, string(form)) {
					t.Fatalf("the log holds the body or part of it (%s %q): %s", name, p, log.String())
				}
			}
		}
	}
}

func loginBody(marker string) []byte {
	return wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("alice"), Data: []byte(marker)}.Encode()
}

const marker = "p49_hdr_only"

func TestRecordOfAWrongKeyPacketHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	addr, _, _ := startServer(t, log)
	c := dial(t, addr, []byte("a-key-this-daemon-has-never-held"))
	body := loginBody(marker)
	c.send(t, wire.TypeAuthen, body, 0)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"no_known_key_matches"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	h := wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen, SeqNo: 1, SessionID: c.sid, Length: uint32(len(body))}
	requireHeaderOnly(t, log, wantRecord{diag: "no_known_key_matches", typ: wire.TypeAuthen, seq: 1, sid: c.sid,
		length: uint32(len(body)), keyRef: "prod_key"}, body, wire.Obfuscate(h, c.key, body))
}

// The same on an authorization packet, which keeps its length.
func TestRecordOfAWrongKeyAuthorizationKeepsItsLength(t *testing.T) {
	log := &syncBuffer{}
	addr, _, _ := startServer(t, log)
	c := dial(t, addr, []byte("a-key-this-daemon-has-never-held"))
	body := wire.AuthorRequest{AuthenMethod: wire.AuthenMethodTACACSPlus, PrivLvl: 15, AuthenType: wire.AuthenTypeASCII,
		Service: wire.AuthenServiceLogin, User: []byte("alice"), Port: []byte("vty0"),
		Args: [][]byte{[]byte("service=shell"), []byte("cmd=" + marker)}}.Encode()
	c.send(t, wire.TypeAuthor, body, 0)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"no_known_key_matches"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	h := wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthor, SeqNo: 1, SessionID: c.sid, Length: uint32(len(body))}
	requireHeaderOnly(t, log, wantRecord{diag: "no_known_key_matches", typ: wire.TypeAuthor, seq: 1, sid: c.sid,
		length: uint32(len(body)), keyRef: "prod_key"}, body, wire.Obfuscate(h, c.key, body))
}

func TestRecordOfAKeyChangedMidConnectionHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	addr, _, _ := startServer(t, log)
	c := dial(t, addr, []byte("k2"))
	c.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypeASCII,
		Service: wire.AuthenServiceLogin, Port: []byte("vty0")}.Encode(), wire.FlagSingleConnect)
	c.recv(t)
	c.key = []byte("k2-but-rotated-underneath-us")
	body := wire.AuthenContinue{UserMsg: []byte(marker)}.Encode()
	c.send(t, wire.TypeAuthen, body, 0)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"malformed_after_validation"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	h := wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen, SeqNo: 3, SessionID: c.sid, Length: uint32(len(body))}
	requireHeaderOnly(t, log, wantRecord{diag: "malformed_after_validation", typ: wire.TypeAuthen, seq: 3, sid: c.sid,
		length: uint32(len(body)), keyRef: "prod_key", version: 2}, body, wire.Obfuscate(h, c.key, body))
}

// A header whose length no TACACS+ packet has is refused before any body is
// read. What follows it on the wire is still never logged, and the length,
// which is the reason for the refusal, is.
func TestRecordOfAMalformedLengthHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	addr, _, _ := startServer(t, log)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	trailing := []byte(marker + " trailing bytes that follow a bad header")
	pkt := make([]byte, 12, 12+len(trailing))
	pkt[0] = 0xc1 // version 12, minor 1
	pkt[1] = byte(wire.TypeAuthen)
	pkt[2] = 1
	binary.BigEndian.PutUint32(pkt[4:8], 0xabcd1234)
	binary.BigEndian.PutUint32(pkt[8:12], 0x7fffffff)
	pkt = append(pkt, trailing...)
	if _, err := conn.Write(pkt); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	conn.Read(make([]byte, 1))
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"not_tacacs"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	requireHeaderOnly(t, log, wantRecord{diag: "not_tacacs", typ: wire.TypeAuthen, seq: 1, sid: 0xabcd1234,
		length: 0x7fffffff, keyRef: "prod_key"}, trailing)
}

func TestRecordOfATLSObfuscatedPacketHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) { d.Limits = slowBackoff() })
	cert := f.deviceCert(t, nil, testpki.Leaf{})
	c, err := f.dialTLS(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(marker + " anything at all")
	seq, sid := c.seq, c.sid
	if err := c.send(wire.TypeAuthor, body, 0); err != nil {
		t.Fatal(err)
	}
	c.recv()
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"obfuscated_over_tls"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	requireHeaderOnly(t, log, wantRecord{diag: "obfuscated_over_tls", typ: wire.TypeAuthor, seq: seq, sid: sid,
		length: uint32(len(body)), transport: "tls"}, body)
}

// A login's cleartext body, over TLS, on a protocol error: the one path where
// the bytes in hand are a password in the clear.
func TestRecordOfATLSProtocolErrorHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	f := newTLSFixture(t, log, nil)
	cert := f.deviceCert(t, nil, testpki.Leaf{})
	c, err := f.dialTLS(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.seq = 255
	sid := c.sid
	body := loginBody(marker)
	if err := c.send(wire.TypeAuthen, body, wire.FlagUnencrypted); err != nil {
		t.Fatal(err)
	}
	c.recv()
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"malformed_after_validation"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	requireHeaderOnly(t, log, wantRecord{diag: "malformed_after_validation", typ: wire.TypeAuthen, seq: 255, sid: sid,
		length: uint32(len(body)), transport: "tls"}, body)
}

// A TLS header with a length no TACACS+ packet has: not_tacacs, and the
// length stays.
func TestRecordOfATLSMalformedLengthKeepsTheLength(t *testing.T) {
	log := &syncBuffer{}
	f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) { d.Limits = slowBackoff() })
	cert := f.deviceCert(t, nil, testpki.Leaf{})
	c, err := f.dialTLS(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	trailing := []byte(marker + " trailing bytes")
	h := wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen, SeqNo: 1, Flags: wire.FlagUnencrypted, SessionID: c.sid, Length: 0x7fffffff}
	if _, err := c.conn.Write(append(h.Encode(), trailing...)); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"not_tacacs"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	requireHeaderOnly(t, log, wantRecord{diag: "not_tacacs", typ: wire.TypeAuthen, seq: 1, sid: c.sid,
		length: 0x7fffffff, transport: "tls"}, trailing)
}

// The length is left out of an authentication packet's record unless it is
// above wire.MaxBodyLen, whatever the diagnosis, and kept on every other type.
func TestHeaderLengthIsLeftOutOfAuthenticationRecords(t *testing.T) {
	diags := []keyring.Diagnosis{keyring.DiagNoKnownKey, keyring.DiagMatchesRetired, keyring.DiagUnencrypted,
		keyring.DiagMalformedAfterValidation, keyring.DiagObfuscatedOverTLS, keyring.DiagUnadmittedSource,
		keyring.DiagDeviceQuarantined, keyring.DiagAdmissionRefused, keyring.DiagAdmissionWithdrawn,
		keyring.DiagTransportMismatch, keyring.DiagTLSRefused, keyring.DiagNotTACACS}
	for _, typ := range []wire.Type{wire.TypeAuthen, wire.TypeAuthor, wire.TypeAcct} {
		for _, n := range []uint32{0, 26, wire.MaxBodyLen, wire.MaxBodyLen + 1, 0x7fffffff} {
			for _, d := range diags {
				got := headerLength(wire.Header{Type: typ, Length: n})
				keep := typ != wire.TypeAuthen || n > wire.MaxBodyLen
				if keep != (got != nil) || (got != nil && *got != n) {
					t.Errorf("type %d, length %d, %s: got %v, kept %v", typ, n, d, got, keep)
				}
			}
		}
	}
}

// A real login packet that fails the header checks for another reason (an
// even seq_no, a bad major version) is not_tacacs too, and its length is a
// password's length plus a fixed part: it stays out. An oversized one, which
// no password can explain, keeps it.
func TestRecordOfANotTACACSLoginHidesItsLength(t *testing.T) {
	body := loginBody(marker)
	cases := map[string]struct {
		h    wire.Header
		body []byte
	}{
		"even_seq_no":    {wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen, SeqNo: 2, SessionID: 0xabcd1234, Length: uint32(len(body))}, body},
		"bad_version":    {wire.Header{MajorVersion: 0xd, Type: wire.TypeAuthen, SeqNo: 1, SessionID: 0xabcd1234, Length: uint32(len(body))}, body},
		"at_the_limit":   {wire.Header{MajorVersion: 0xd, Type: wire.TypeAuthen, SeqNo: 1, SessionID: 0xabcd1234, Length: wire.MaxBodyLen}, body},
		"past_the_limit": {wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen, SeqNo: 1, SessionID: 0xabcd1234, Length: wire.MaxBodyLen + 1}, body},
	}
	for name, c := range cases {
		c := c
		t.Run("plain_"+name, func(t *testing.T) {
			log := &syncBuffer{}
			addr, _, _ := startServer(t, log)
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write(append(c.h.Encode(), c.body...)); err != nil {
				t.Fatal(err)
			}
			if !waitFor(t, func() bool { return log.contains(`"diagnosis":"not_tacacs"`) }) {
				t.Fatalf("log: %s", log.String())
			}
			requireHeaderOnly(t, log, wantRecord{diag: "not_tacacs", typ: wire.TypeAuthen, seq: c.h.SeqNo, sid: c.h.SessionID,
				length: c.h.Length, keyRef: "prod_key"}, c.body)
		})
		t.Run("tls_"+name, func(t *testing.T) {
			log := &syncBuffer{}
			f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) { d.Limits = slowBackoff() })
			cert := f.deviceCert(t, nil, testpki.Leaf{})
			cl, err := f.dialTLS(t, &cert, nil)
			if err != nil {
				t.Fatal(err)
			}
			h := c.h
			h.Flags = wire.FlagUnencrypted
			if _, err := cl.conn.Write(append(h.Encode(), c.body...)); err != nil {
				t.Fatal(err)
			}
			if !waitFor(t, func() bool { return log.contains(`"diagnosis":"not_tacacs"`) }) {
				t.Fatalf("log: %s", log.String())
			}
			requireHeaderOnly(t, log, wantRecord{diag: "not_tacacs", typ: wire.TypeAuthen, seq: h.SeqNo, sid: h.SessionID,
				length: h.Length, transport: "tls"}, c.body)
		})
	}
}
