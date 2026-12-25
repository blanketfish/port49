package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/clientkey"
	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/hwkeysetup"
	"github.com/blanketfish/port49/internal/mfatouch"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/printsafe"
)

// A broker with require_hardware_key_touch on issues a certificate only with a
// security key's touch (spec §13 decision 77). `port49 login` reads that from
// GET /v1/config (issuance.hardware_key_touch_required), checks the keys before
// a browser is opened or a password asked, and touches last: right before the
// request that carries the proof, on the connection the proof is for. A broker
// that does not say it (an older one, or the setting off) is asked as before.

// openKeyRef opens a key reference with no PIN, as the agent opens its touch
// key: a var so a test gives it a token.
var openKeyRef = clientkey.Open

// hwkeySetupAdvice is what to do when this computer is not set up for a
// security key.
const hwkeySetupAdvice = "run `port49 hwkey setup` with your security key plugged in (it checks the key and writes " +
	"issued_key and touch_key to your config file), then run `port49 login` again"

// touchRequired is whether the broker asked for a touch with every certificate.
func touchRequired(c api.Config) bool {
	return c.Issuance != nil && c.Issuance.HardwareKeyTouchRequired
}

// requireSecurityKey is the first check of a login at a broker that needs a
// touch, made from the configuration alone, before the key is opened and before
// any prompt: the login key must be a security key's (issued_key, in a pkcs11
// store) with a touch_key beside it. hasModule is whether this port49 can talk
// to a security key (clientkey.HasPKCS11).
func requireSecurityKey(sf *sessionFlags, hasModule bool) error {
	lead := fmt.Sprintf("the broker at %s issues a certificate only with a touch of your security key, and ", sf.broker)
	named := cmp.Or(sf.issuedKeyStore, storeAuto)
	switch {
	case !hasModule:
		return errors.New(lead + "this port49 was built without security key support (the static build, as in the " +
			"container image); use the client release")
	case named != storeAuto && named != storePKCS:
		return fmt.Errorf("%sissued_key_store is %s, which keeps your login key off your security key: set it to auto "+
			"or pkcs11, and %s", lead, named, hwkeySetupAdvice)
	case sf.issuedKey == "" || sf.touchKey == "":
		return fmt.Errorf("%syour config file names no security key for it (issued_key and touch_key): %s", lead, hwkeySetupAdvice)
	case !strings.HasPrefix(sf.issuedKey, "pkcs11:"):
		return fmt.Errorf("%sissued_key is not a security key (a pkcs11: reference): %s", lead, hwkeySetupAdvice)
	}
	return nil
}

// touchSigner proves a security key's touch for a certificate request. It
// holds the touch key, open, and the attestations that show it and the session
// key are one device's.
type touchSigner struct {
	key   hwkey.Key
	chain []string
	say   func(string)
}

func (t *touchSigner) close() {
	if t != nil && t.key != nil {
		_ = t.key.Close()
	}
}

// newTouchSigner is the second check of a login at a broker that needs a
// touch, made once the login key is open and unlocked and still before any
// browser or password: the touch key opens, sits on the login key's own
// token, and shows attestations the broker would accept under the roots it
// serves. Nothing is touched. On any failure it says what to do.
func newTouchSigner(sf *sessionFlags, session hwkey.Key, conf api.Config, stderr io.Writer) (*touchSigner, error) {
	fail := func(format string, a ...any) (*touchSigner, error) {
		return nil, fmt.Errorf(format, a...)
	}
	if conf.HardwareKeyTouch == nil || conf.HardwareKeyTouch.AttestationRootsPEM == "" {
		return fail("the broker at %s cannot check security keys now (it has no attestation roots loaded), so it issues "+
			"no certificates; tell its operator", sf.broker)
	}
	anchors, err := pivattest.ParseAnchors([]byte(conf.HardwareKeyTouch.AttestationRootsPEM))
	if err != nil || anchors.Roots == nil {
		return fail("the broker at %s cannot check security keys now (the roots it serves do not load); tell its operator",
			sf.broker)
	}
	tk, err := openKeyRef(sf.touchKey, nil)
	if err != nil {
		return fail("your touch key did not open: %s; plug in your security key, or %s", printsafe.Line(unprefixed(err), 300),
			hwkeySetupAdvice)
	}
	ok := false
	defer func() {
		if !ok {
			_ = tk.Close()
		}
	}()
	if same, why := agent.SameToken(session, tk); !same {
		return fail("the key you sign in with (issued_key) and the key you touch (touch_key) are not on one security "+
			"key (%s); %s", printsafe.Line(why, 200), hwkeySetupAdvice)
	}
	if tk.State() == hwkey.Locked {
		switch {
		case len(sf.pin) > 0:
			if err := tk.Unlock(slices.Clone(sf.pin)); err != nil {
				return fail("your touch key stayed locked: %s", printsafe.Line(unprefixed(err), 300))
			}
		default:
			if r, can := tk.(interface{ ReadLogin() }); can {
				r.ReadLogin() // the token was logged in by the session key's PIN
			}
		}
	}
	keys := hwkeysetup.Keys{Session: session, Touch: tk, SessionSlot: "", RootsFrom: sf.broker}
	if report := hwkeysetup.Inspect(keys, &anchors, time.Now()); !report.Ready {
		for _, c := range report.Checks {
			if !c.OK {
				return fail("your security key would not be accepted by the broker (%s: %s); run `port49 hwkey status` "+
					"to see each check, and `port49 hwkey setup` to fix it", c.Name, printsafe.Line(c.Why, 300))
			}
		}
		return fail("your security key would not be accepted by the broker; run `port49 hwkey status`")
	}
	certs := tokenCertificates(session, tk)
	chain, err := mfatouch.Chain(certs, tk.Public(), session.Public())
	if err != nil {
		return fail("your security key shows no attestation the broker could check; %s", hwkeySetupAdvice)
	}
	ok = true
	return &touchSigner{key: tk, chain: chain, say: func(s string) { fmt.Fprintln(stderr, s) }}, nil
}

// tokenCertificates are the certificate objects the keys' tokens list, the
// attestations among them.
func tokenCertificates(keys ...hwkey.Key) []*x509.Certificate {
	var out []*x509.Certificate
	for _, k := range keys {
		if c, ok := k.(mfatouch.Certificates); ok {
			if list, err := c.Certificates(); err == nil {
				out = append(out, list...)
			}
		}
	}
	return out
}

// touchFailed is the touch itself failing (a key that was not touched in time,
// or pulled), or the connection changing under it, as distinct from the broker
// not answering.
type touchFailed struct{ err error }

func (e *touchFailed) Error() string { return e.err.Error() }
func (e *touchFailed) Unwrap() error { return e.err }

// tlsStateOf is the TLS state of a connection the transport dialed.
func tlsStateOf(c net.Conn) (tls.ConnectionState, bool) {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, false
	}
	return tc.ConnectionState(), true
}

// do sends req, which has no body yet, with a touch for the CSR csr: the
// connection and its exporter value are read off a GET /v1/config, the touch
// key signs (the touch is made here, with no request in flight), and body
// builds the request body with that proof, which is posted only if the
// connection the transport takes is still the one signed over. Neither a
// touch not made nor a connection that changed is retried: a retry would
// blink the key for a touch nobody was there for. It returns the response as
// http.Client.Do would, and a transport failure as http.Client.Do would.
func (t *touchSigner) do(ctx context.Context, pool *x509.CertPool, verify func(tls.ConnectionState) error,
	req *http.Request, csr []byte, body func(*api.IssueTouch) ([]byte, error)) (*http.Response, error) {
	c := &http.Client{CheckRedirect: mfatouch.NoRedirect, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 1,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, VerifyConnection: verify}}}
	defer c.CloseIdleConnections()
	ekm, err := exporterOf(ctx, c, req.URL.Scheme+"://"+req.URL.Host)
	if err != nil {
		return nil, err
	}
	if t.say != nil {
		t.say("port49: touch your key now")
	}
	sig, err := mfatouch.SignIssue(t.key, sha256.Sum256(csr), ekm)
	if err != nil {
		return nil, &touchFailed{fmt.Errorf("the touch was not made: %w", err)}
	}
	b, err := body(&api.IssueTouch{Signature: base64.RawURLEncoding.EncodeToString(sig), Attestation: t.chain})
	if err != nil {
		return nil, err
	}
	resp, err := mfatouch.PostIssue(ctx, c.Do, req, b, ekm, tlsStateOf)
	clear(b)
	if errors.Is(err, mfatouch.ErrConnectionChanged) {
		return nil, &touchFailed{errors.New("the connection to the broker changed while you touched your key, so " +
			"nothing was sent; run `port49 login` again")}
	}
	return resp, err
}

// exporterOf is the issue exporter value of the connection a GET /v1/config
// comes back on; the connection stays in the transport's pool for the post, and
// has then been used once, so the broker holds it by its idle time and not its
// first request's header time (a touch may take longer than that).
func exporterOf(ctx context.Context, c *http.Client, origin string) ([]byte, error) {
	var state tls.ConnectionState
	var have bool
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		state, have = tlsStateOf(i.Conn)
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, origin+"/v1/config", http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if !have {
		return nil, errors.New("the connection to the broker is not TLS")
	}
	return mfatouch.IssueExporter(state)
}

// issueFailureIsTouch says whether err is a touch that was not made or a
// connection that changed, which a login says as it is and does not take for
// an unreachable broker.
func issueFailureIsTouch(err error) bool {
	var tf *touchFailed
	return errors.As(err, &tf)
}
