package server

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net"
	"regexp"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/tacacs/wire"
	"github.com/blanketfish/port49/internal/testpki"
)

// A record for a packet no key could open holds the header and the source,
// and nothing derived from the body: not the bytes, and not a hash of them. A
// hash of a password-bearing body lets whoever has the device's key and the
// log test guesses offline. These tests read the whole log, so a hash under
// any key name, a copy of the body, or a new field all fail.

// unvalidatedKeys is every key an unvalidated block may hold (decision.Unvalidated).
var unvalidatedKeys = map[string]bool{
	"source": true, "diagnosis": true, "key_ref": true, "version": true, "type": true,
	"seq_no": true, "session_id": true, "length": true, "transport": true,
	"tls_outcome": true, "detail": true, "cert_sha256": true,
}

var (
	longHex       = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
	certHashField = regexp.MustCompile(`"cert_sha256":"[0-9a-fA-F]*"`)
)

// requireHeaderOnly fails when the log holds an unvalidated record with a key
// outside the header fields, any run of 32 or more hex digits other than a
// certificate fingerprint, or a copy of any of the body forms in bodies.
func requireHeaderOnly(t *testing.T, log *syncBuffer, diag string, bodies ...[]byte) {
	t.Helper()
	var seen int
	for _, r := range log.records(t) {
		u, _ := r["unvalidated"].(map[string]any)
		if u == nil || u["diagnosis"] != diag {
			continue
		}
		seen++
		for k := range u {
			if !unvalidatedKeys[k] {
				t.Fatalf("an unvalidated record has the field %q, which is not a header field: %v", k, u)
			}
		}
	}
	if seen == 0 {
		t.Fatalf("no %s record: %s", diag, log.String())
	}
	text := certHashField.ReplaceAllString(log.String(), "")
	if m := longHex.FindString(text); m != "" {
		t.Fatalf("the log holds a hash-like value %q: %s", m, log.String())
	}
	for _, b := range bodies {
		for name, form := range map[string][]byte{
			"raw": b, "hex": []byte(hex.EncodeToString(b)), "base64": []byte(base64.StdEncoding.EncodeToString(b)),
			"base64url": []byte(base64.URLEncoding.EncodeToString(b)), "base64raw": []byte(base64.RawStdEncoding.EncodeToString(b)),
		} {
			if len(form) > 0 && bytes.Contains([]byte(log.String()), form) {
				t.Fatalf("the log holds the body (%s): %s", name, log.String())
			}
		}
	}
}

func loginBody(marker string) []byte {
	return wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypePAP,
		Service: wire.AuthenServiceLogin, User: []byte("alice"), Data: []byte(marker)}.Encode()
}

func TestRecordOfAWrongKeyPacketHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	addr, _, _ := startServer(t, log)
	c := dial(t, addr, []byte("a-key-this-daemon-has-never-held"))
	body := loginBody("p49_hdr_only")
	c.send(t, wire.TypeAuthen, body, 0)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"no_known_key_matches"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	h := wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen, SeqNo: 1, SessionID: c.sid, Length: uint32(len(body))}
	requireHeaderOnly(t, log, "no_known_key_matches", body, wire.Obfuscate(h, c.key, body), []byte("p49_hdr_only"))
}

func TestRecordOfAKeyChangedMidConnectionHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	addr, _, _ := startServer(t, log)
	c := dial(t, addr, []byte("k2"))
	c.send(t, wire.TypeAuthen, wire.AuthenStart{Action: wire.AuthenActionLogin, AuthenType: wire.AuthenTypeASCII,
		Service: wire.AuthenServiceLogin, Port: []byte("vty0")}.Encode(), wire.FlagSingleConnect)
	c.recv(t)
	c.key = []byte("k2-but-rotated-underneath-us")
	body := wire.AuthenContinue{UserMsg: []byte("p49_hdr_only")}.Encode()
	c.send(t, wire.TypeAuthen, body, 0)
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"malformed_after_validation"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	h := wire.Header{MajorVersion: 0xc, Type: wire.TypeAuthen, SeqNo: 3, SessionID: c.sid, Length: uint32(len(body))}
	requireHeaderOnly(t, log, "malformed_after_validation", body, wire.Obfuscate(h, c.key, body), []byte("p49_hdr_only"))
}

// A header whose length no TACACS+ packet has is refused before any body is
// read. What follows it on the wire is still never logged.
func TestRecordOfAMalformedLengthHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	addr, _, _ := startServer(t, log)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	trailing := []byte("p49_hdr_only trailing bytes that follow a bad header")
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
	if !waitFor(t, func() bool { return log.contains(`"unvalidated"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	diag := "not_tacacs"
	if !log.contains(`"diagnosis":"not_tacacs"`) {
		diag = "unencrypted_refused"
	}
	requireHeaderOnly(t, log, diag, trailing, []byte("p49_hdr_only"))
}

func TestRecordOfATLSObfuscatedPacketHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	f := newTLSFixture(t, log, func(d *Deps, _ *tlsFixture) { d.Limits = slowBackoff() })
	cert := f.deviceCert(t, nil, testpki.Leaf{})
	c, err := f.dialTLS(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("p49_hdr_only anything at all")
	if err := c.send(wire.TypeAuthor, body, 0); err != nil {
		t.Fatal(err)
	}
	c.recv()
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"obfuscated_over_tls"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	requireHeaderOnly(t, log, "obfuscated_over_tls", body)
}

func TestRecordOfATLSProtocolErrorHoldsHeaderFieldsOnly(t *testing.T) {
	log := &syncBuffer{}
	f := newTLSFixture(t, log, nil)
	cert := f.deviceCert(t, nil, testpki.Leaf{})
	c, err := f.dialTLS(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.seq = 255
	body := loginBody("p49_hdr_only")
	if err := c.send(wire.TypeAuthen, body, wire.FlagUnencrypted); err != nil {
		t.Fatal(err)
	}
	c.recv()
	if !waitFor(t, func() bool { return log.contains(`"diagnosis":"malformed_after_validation"`) }) {
		t.Fatalf("log: %s", log.String())
	}
	requireHeaderOnly(t, log, "malformed_after_validation", body)
}
