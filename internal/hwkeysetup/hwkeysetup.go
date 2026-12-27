// Package hwkeysetup is what `port49 hwkey setup` and `port49 hwkey status`
// share (spec §13 decision 55 rulings 16 and 17): the checks of a user's
// security key for hardware_key_touch, the roots they run against, and the
// module they load. It is read-only on the token. Every check is the broker's
// own, pivattest.VerifyPair, and none repeats a step of it; every string it
// returns has passed serialmask.MaskSerial.
package hwkeysetup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/hwkey"
	"github.com/blanketfish/port49/internal/hwkey/pkcs11"
	"github.com/blanketfish/port49/internal/hwkey/serialmask"
	"github.com/blanketfish/port49/internal/mfatouch"
	"github.com/blanketfish/port49/internal/pivattest"
)

// SlotIDs maps a PIV slot to the CKA_ID libykcs11 gives its objects. 9a, 9c
// and 9e are measured (tests/lab/results/L60-ser8.md, the read-only-session
// table: 0x01, 0x02, 0x04, and f9 at 0x19), and the L91 capture of the same
// token lists the same IDs (a capture, not a lab measurement of hwkey). 9d is
// the PIV standard's and unmeasured, and no default uses it.
//
// The retired slots 82 to 95 are 0x05 to 0x18, in that order: Yubico's "Key Mapping"
// table (https://developers.yubico.com/yubico-piv-tool/YKCS11/: 1 = 9a, 2 = 9c,
// 3 = 9d, 4 = 9e, 5 to 24 = 82 to 95). Read from that page, not yet measured on a
// token: the owner's key test (touch-slot test script) checks it.
var SlotIDs = func() map[string]byte {
	m := map[string]byte{"9a": 0x01, "9c": 0x02, "9d": 0x03, "9e": 0x04}
	for i, s := range RetiredSlots {
		m[s] = byte(0x05 + i)
	}
	return m
}()

// RetiredSlots are the PIV retired key-management slots, 82 to 95 (hex), in order.
var RetiredSlots = func() []string {
	var out []string
	for n := 0x82; n <= 0x95; n++ {
		out = append(out, fmt.Sprintf("%02x", n))
	}
	return out
}()

// TouchSlots are the slots the touch key may be in, in the order they are tried: 9c, then 82 to 95.
var TouchSlots = append([]string{"9c"}, RetiredSlots...)

// SlotURI is the pkcs11: reference of the key in slot on the token labelled
// tokenLabel, through module, built by pkcs11's own encoder. It can carry the
// serial (the label does): print it only through serialmask.MaskSerial.
func SlotURI(module, tokenLabel, slot string) (string, error) {
	id, ok := SlotIDs[slot]
	if !ok {
		return "", fmt.Errorf("%q is not a PIV slot port49 knows (9a, 9c, 9d, 9e or 82 to 95)", slot)
	}
	return pkcs11.URI{Token: tokenLabel, ID: []byte{id}, ModulePath: module}.String(), nil
}

// The closed set of check names.
const (
	CheckSessionSlot      = "session_slot"
	CheckTouchSlot        = "touch_slot"
	CheckAttestationRoots = "attestation_roots"
	CheckSessionAttested  = "session_attested"
	CheckTouchAttested    = "touch_attested"
	CheckTouchPolicy      = "touch_policy"
	CheckSameToken        = "same_token"

	// Status alone.
	CheckConfigIssuedKey   = "config_issued_key"
	CheckConfigTouchKey    = "config_touch_key"
	CheckIssuedCertificate = "issued_certificate"
	CheckCertificateExpiry = "certificate_expiry"
	CheckAgent             = "agent"
)

// CheckNames is every name a Check may carry.
var CheckNames = []string{
	CheckSessionSlot, CheckTouchSlot, CheckAttestationRoots, CheckSessionAttested, CheckTouchAttested,
	CheckTouchPolicy, CheckSameToken,
	CheckConfigIssuedKey, CheckConfigTouchKey, CheckIssuedCertificate, CheckCertificateExpiry, CheckAgent,
}

// Check is one finding. Why is a fixed sentence, never a serial, PIN or secret.
type Check struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Why  string `json:"why"`
}

// Report is what Inspect finds. Token is the token's label with the serial
// masked as <serial>; Roots is the roots line's text after "roots: ".
type Report struct {
	Token  string  `json:"token"`
	Roots  string  `json:"roots"`
	Checks []Check `json:"checks"`
	Ready  bool    `json:"ready"`
	// TouchKeySlot is the slot the touch key was looked for in (9c, or 82 to 95).
	TouchKeySlot string `json:"touch_key_slot,omitempty"`
}

// Failed is the check named name, if it failed.
func (r Report) Failed(name string) bool {
	for _, c := range r.Checks {
		if c.Name == name && !c.OK {
			return true
		}
	}
	return false
}

// failedForReal is Failed, except a check that was only not made because an earlier one failed.
func (r Report) failedForReal(name string) bool {
	for _, c := range r.Checks {
		if c.Name == name && !c.OK && !strings.HasPrefix(c.Why, "not checked") {
			return true
		}
	}
	return false
}

// FirstFailure is the first failed check that was made: one whose reason says "not checked" only follows
// from an earlier failure and is never the cause.
func (r Report) FirstFailure() (Check, bool) {
	for _, c := range r.Checks {
		if !c.OK && !strings.HasPrefix(c.Why, "not checked") {
			return c, true
		}
	}
	return Check{}, false
}

// ChainFailure is, in plain words, why a key is refused when the cause is that its attestation does not chain
// to the roots in hand (the broker's list of the certificates of your key makers), and "" for any other cause.
func (r Report) ChainFailure() string {
	c, ok := r.FirstFailure()
	if !ok || (c.Name != CheckTouchAttested && c.Name != CheckSessionAttested) || !strings.Contains(c.Why, "does not verify against the roots") {
		return ""
	}
	return "port49 does not know the certificate this key's maker used, usually because the key is newer than the broker's list. " +
		"Tell whoever runs port49 to update attestation_roots_file (Yubico publishes the current file)"
}

// Append adds checks to the report (status's, beyond ruling 16's), masked, and
// recomputes Ready.
func (r *Report) Append(checks ...Check) {
	for _, c := range checks {
		c.Why = serialmask.MaskSerial(c.Why)
		r.Checks = append(r.Checks, c)
	}
	*r = finish(*r)
}

// Keys is what Inspect looks at: the keys opened in the session and touch
// slots (nil when the slot holds none, with the reason in SessionWhy or
// TouchWhy) and where the roots came from, for a message that names them.
type Keys struct {
	Session, Touch         hwkey.Key
	SessionWhy, TouchWhy   string
	SessionSlot, RootsFrom string
	// TouchSlot is where the touch key is looked for: 9c when empty.
	TouchSlot string
}

// Inspect runs the checks of ruling 16 on k against anchors (nil for none) at
// now. A check that cannot be made because an earlier one failed fails, saying
// so: nothing unverified counts as passed.
func Inspect(k Keys, anchors *pivattest.Anchors, now time.Time) Report {
	var r Report
	touchSlot := cmpOr(k.TouchSlot, "9c")
	r.TouchKeySlot = touchSlot
	add := func(name string, ok bool, why string) {
		r.Checks = append(r.Checks, Check{Name: name, OK: ok, Why: serialmask.MaskSerial(why)})
	}
	slot := cmpOr(k.SessionSlot, "9a")
	add(CheckSessionSlot, k.Session != nil, ifNil(k.Session, cmpOr(k.SessionWhy, "slot "+slot+" holds no key libykcs11 lists")))
	add(CheckTouchSlot, k.Touch != nil, ifNil(k.Touch, cmpOr(k.TouchWhy, "slot "+touchSlot+" holds no key libykcs11 lists")))
	rootsOK := anchors != nil && anchors.Roots != nil
	add(CheckAttestationRoots, rootsOK, ifBool(!rootsOK, "no attestation roots"))

	notReached := func(why string) {
		for _, n := range []string{CheckSessionAttested, CheckTouchAttested, CheckTouchPolicy, CheckSameToken} {
			add(n, false, "not checked: "+why)
		}
	}
	switch {
	case k.Session == nil || k.Touch == nil:
		notReached("a key is missing")
		return finish(r)
	case !rootsOK:
		notReached("there are no roots")
		return finish(r)
	}

	certs := union(k.Session, k.Touch)
	chain, err := mfatouch.Chain(certs, k.Touch.Public(), k.Session.Public())
	if err != nil {
		// No device certificate on the tokens signs an attestation of both keys.
		own := func(key hwkey.Key) bool {
			_, err := mfatouch.Chain(union(key), key.Public(), key.Public())
			return err == nil
		}
		add(CheckSessionAttested, own(k.Session), ifBool(!own(k.Session), "the token holds no attestation certificate for this key"))
		add(CheckTouchAttested, own(k.Touch), ifBool(!own(k.Touch), "the token holds no attestation certificate for this key"))
		add(CheckTouchPolicy, false, "not checked: the two keys share no device certificate")
		add(CheckSameToken, false, "the two keys' attestations do not share one device certificate")
		return finish(r)
	}
	touchC, deviceC, sessionC, err := decode(chain)
	if err != nil {
		notReached("an attestation certificate does not parse")
		return finish(r)
	}
	sessionAtt, _, why, verr := pivattest.VerifyPair(*anchors, deviceC, sessionC, touchC, now)
	detail := func() string {
		return "does not verify against the roots (" + cmpOr(k.RootsFrom, "the roots given") + "): " + short(verr)
	}
	switch why {
	case "touch_slot_chain":
		add(CheckSessionAttested, false, "not checked: the touch slot failed first, against the same roots")
		add(CheckTouchAttested, false, "the touch slot's attestation "+detail())
		add(CheckTouchPolicy, false, "not checked: the touch slot's attestation failed")
		add(CheckSameToken, false, "not checked: the touch slot's attestation failed")
		return finish(r)
	case "session_slot_chain":
		add(CheckSessionAttested, false, "the session slot's attestation "+detail())
		add(CheckTouchAttested, true, "")
		add(CheckTouchPolicy, false, "not checked: the session slot's attestation failed")
		add(CheckSameToken, false, "not checked: the session slot's attestation failed")
		return finish(r)
	}
	// The broker does not look at the session key's touch policy; port49 signs with it all day, so a key
	// that needs a touch each time would blink at every sign-in.
	if sessionAtt.TouchPolicy != 0 && sessionAtt.TouchPolicy != pivattest.TouchNever {
		add(CheckSessionAttested, false, "the sign-in key in slot "+cmpOr(k.SessionSlot, "9a")+" needs a touch each time it signs (touch policy "+
			pivattest.TouchPolicyName(sessionAtt.TouchPolicy)+"), and port49 signs with it all day: it must be made with touch policy never")
	} else {
		add(CheckSessionAttested, true, "")
	}
	add(CheckTouchAttested, true, "")
	if why == "touch_policy" {
		add(CheckTouchPolicy, false, "the touch key must be made with touch policy always: "+short(verr))
	} else if why == "device_mismatch" {
		add(CheckTouchPolicy, false, "not checked: the keys are on different devices")
	} else {
		add(CheckTouchPolicy, true, "")
	}
	same, sameWhy := agent.SameToken(k.Session, k.Touch)
	switch {
	case why == "device_mismatch":
		add(CheckSameToken, false, "the touch key and the session key are not attested by the same device")
	case !same:
		add(CheckSameToken, false, sameWhy)
	default:
		add(CheckSameToken, true, "")
	}
	return finish(r)
}

func finish(r Report) Report {
	r.Ready = true
	for _, c := range r.Checks {
		r.Ready = r.Ready && c.OK
	}
	return r
}

// short is err's text on one line, bounded, and masked.
func short(err error) string {
	if err == nil {
		return ""
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func ifNil(k hwkey.Key, why string) string {
	if k == nil {
		return why
	}
	return ""
}

func ifBool(b bool, s string) string {
	if b {
		return s
	}
	return ""
}

// certLister is a key whose token lists its certificate objects
// (pkcs11.Signer, hwfake.Key).
type certLister interface {
	Certificates() ([]*x509.Certificate, error)
}

// union is every certificate the keys' tokens list, once each.
func union(keys ...hwkey.Key) []*x509.Certificate {
	var out []*x509.Certificate
	for _, k := range keys {
		l, ok := k.(certLister)
		if !ok {
			continue
		}
		certs, err := l.Certificates()
		if err != nil {
			continue
		}
		for _, c := range certs {
			if !slices.ContainsFunc(out, func(o *x509.Certificate) bool { return o.Equal(c) }) {
				out = append(out, c)
			}
		}
	}
	return out
}

// decode is mfatouch.Chain's answer (touch, device, session) parsed.
func decode(chain []string) (touch, device, session *x509.Certificate, err error) {
	var cs [3]*x509.Certificate
	for i, s := range chain {
		der, derr := base64.RawURLEncoding.DecodeString(s)
		if derr != nil {
			return nil, nil, nil, derr
		}
		if cs[i], err = x509.ParseCertificate(der); err != nil {
			return nil, nil, nil, err
		}
	}
	return cs[0], cs[1], cs[2], nil
}

// Roots are the attestation roots a run checks against and where they came from.
type Roots struct {
	Anchors pivattest.Anchors
	// Source is "--roots <file>" or "from broker <host>".
	Source string
}

// The refusals LoadRoots returns, each exit 2.
var (
	ErrNoRoots           = errors.New("no attestation roots")
	ErrBrokerUnreachable = errors.New("broker unreachable")
	// ErrBrokerUntrusted is a broker whose certificate is not from the
	// configured broker CA: a trust failure, not an outage (pre-flight F21).
	ErrBrokerUntrusted = errors.New("broker certificate not trusted")
)

// rootsError carries the sentence a user reads and the sentinel it is.
type rootsError struct {
	sentinel error
	msg      string
}

func (e *rootsError) Error() string        { return e.msg }
func (e *rootsError) Is(target error) bool { return target == e.sentinel }

// LoadRoots reads the roots a run checks against. rootsFile first, for offline
// use; otherwise fetch, which is the broker's GET /v1/config over TLS to the
// configured broker CA. broker only names the host in a message.
func LoadRoots(ctx context.Context, rootsFile, broker string, fetch func(ctx context.Context) (api.Config, error)) (Roots, error) {
	if rootsFile != "" {
		b, err := os.ReadFile(rootsFile)
		if err != nil {
			return Roots{}, fmt.Errorf("reading --roots %s: %w", rootsFile, errors.Unwrap(err))
		}
		a, err := pivattest.ParseAnchors(b)
		if err != nil {
			return Roots{}, fmt.Errorf("--roots %s: %w", rootsFile, err)
		}
		return Roots{Anchors: a, Source: "--roots " + rootsFile}, nil
	}
	host := hostOf(broker)
	if broker == "" || fetch == nil {
		return Roots{}, &rootsError{ErrNoRoots, "no attestation roots: no broker is configured to fetch them from; " +
			"pass --roots FILE, or --broker URL"}
	}
	conf, err := fetch(ctx)
	if err != nil {
		var uae x509.UnknownAuthorityError
		var cv *tls.CertificateVerificationError
		if errors.Is(err, ErrBrokerUntrusted) || errors.As(err, &uae) || errors.As(err, &cv) {
			return Roots{}, &rootsError{ErrBrokerUntrusted, fmt.Sprintf("the broker %s did not present a certificate from the "+
				"configured broker CA, so the attestation roots were not fetched: check broker_ca, or pass --roots FILE", host)}
		}
		return Roots{}, &rootsError{ErrBrokerUnreachable, fmt.Sprintf("the broker %s is unreachable, so the attestation roots "+
			"could not be fetched: retry, or pass --roots FILE", host)}
	}
	if conf.HardwareKeyTouch == nil || conf.HardwareKeyTouch.AttestationRootsPEM == "" {
		return Roots{}, &rootsError{ErrNoRoots, fmt.Sprintf("no attestation roots: the broker %s serves none, so it does not "+
			"verify hardware_key_touch (broker.identity.per_login_mfa.hardware_key_touch.attestation_roots_file is not set); "+
			"pass --roots FILE", host)}
	}
	a, err := pivattest.ParseAnchors([]byte(conf.HardwareKeyTouch.AttestationRootsPEM))
	if err != nil {
		return Roots{}, fmt.Errorf("the roots the broker %s served do not parse: %w", host, err)
	}
	return Roots{Anchors: a, Source: "from broker " + host}, nil
}

func hostOf(broker string) string {
	if u, err := url.Parse(broker); err == nil && u.Host != "" {
		return u.Host
	}
	return broker
}

// ErrNoModule is no libykcs11 anywhere setup looks (exit 2).
var ErrNoModule = errors.New("no libykcs11 found; install yubico-piv-tool or pass --module")

// NoModuleMessage is the line printed when no module is found. On macOS no path is probed (none is
// confirmed: Homebrew's formula names no libykcs11 file, and its prefix is group-writable, which
// userconfig.CheckOwned refuses), so it says to pass --module and does not tell a Mac user who has
// yubico-piv-tool to install it.
func NoModuleMessage(goos string) string {
	if goos == "darwin" {
		return "no libykcs11 is probed on macOS: pass --module PATH, the libykcs11.dylib of your yubico-piv-tool install"
	}
	return ErrNoModule.Error()
}

// ModuleCandidates are the system paths a libykcs11 is probed at, in order,
// under root (a stand-in for "/" in tests). Each path is one a package's
// published file list shows (checked 2026-11-02); a path no package is known to
// install is not listed.
//
//   - Debian and Ubuntu, package ykcs11 (packages.debian.org file list, amd64):
//     /usr/lib/<multiarch>/libykcs11.so.2 and libykcs11.so, <multiarch> being
//     x86_64-linux-gnu or aarch64-linux-gnu. The arm64 list was not fetched; it
//     is the same package under the multiarch directory. The L60 and L86
//     harnesses load /usr/lib/x86_64-linux-gnu/libykcs11.so on the SER8.
//   - Fedora and RHEL, package yubico-piv-tool (packages.fedoraproject.org, rawhide):
//     /usr/lib64/libykcs11.so.2. The unversioned libykcs11.so is not in that
//     package's list, so it is not probed.
//   - macOS: none (re-checked 2026-11-02, fix round 1). The ykcs11 CMake install rules put
//     the shared library in the install lib dir under the name libykcs11, but Homebrew's
//     formula page and API list no installed file and no Intel bottle, so the file name at
//     Homebrew's prefix is not shown by a package. A Homebrew prefix is also group-writable
//     (admin group), which userconfig.CheckOwned refuses. A Mac passes --module. No Linux
//     /usr/local/lib path either: only a source build puts one there.
func ModuleCandidates(root, goos, goarch string) []string {
	var rel []string
	switch goos {
	case "linux":
		if multi := map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"}[goarch]; multi != "" {
			rel = append(rel, "usr/lib/"+multi+"/libykcs11.so.2", "usr/lib/"+multi+"/libykcs11.so")
		}
		rel = append(rel, "usr/lib64/libykcs11.so.2")
	}
	out := make([]string, len(rel))
	for i, p := range rel {
		out[i] = filepath.Join(root, "/", p)
	}
	return out
}

// FindModule is the first candidate that exists and passes check (the rule the
// agent applies to a module: userconfig.CheckOwned). A path that does not exist
// is passed over silently; one that exists and fails is skipped with one line
// to say. None is ErrNoModule.
func FindModule(root, goos, goarch string, check func(string) error, say func(string)) (string, error) {
	for _, p := range ModuleCandidates(root, goos, goarch) {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if err := check(p); err != nil {
			say(fmt.Sprintf("skipping %s: %v", p, err))
			continue
		}
		return p, nil
	}
	return "", ErrNoModule
}

// ListsEveryKey is whether a module and token this old and new list a key in every slot that holds one, so that a
// slot with nothing listed is empty. libykcs11 packs a version's minor and patch into one number
// (ykcs11/token.c get_token_version: minor = 10 * minor + patch; https://github.com/Yubico/yubico-piv-tool/blob/master/ykcs11/token.c),
// so firmware 5.2.7 is {5, 27}, 5.3.0 is {5, 30}, 5.4.3 is {5, 43}, 5.7.4 is {5, 74}, and library 2.6.1 is {2, 61}.
//
// An imported key with no certificate is listed only from the slot's metadata, which firmware 5.3.0 and later
// have ({5, 30}); a key made on the YubiKey is listed from its attestation (4.3 and later) and needs no more. A
// libykcs11 older than 2.6.1 cannot parse an Ed25519 or X25519 public key from metadata and drops it (2.6.1:
// "Fix handling ED25519 and X25519 keys"), so that key is hidden: library {2, 61} and later. A version that was
// not read is {0, 0}, which is not enough. Read from Yubico's source and release notes; unmeasured on a token.
func ListsEveryKey(firmware, library [2]int) bool {
	atLeast := func(v [2]int, major, minor int) bool { return v[0] > major || v[0] == major && v[1] >= minor }
	return atLeast(firmware, 5, 30) && atLeast(library, 2, 61)
}

// FirmwareShowsKeys is whether the YubiKey's own firmware (5.3.0 and later) lets ykman show any key in a slot.
func FirmwareShowsKeys(firmware [2]int) bool {
	return firmware[0] > 5 || firmware[0] == 5 && firmware[1] >= 30
}

// TouchUsable is whether k settles the choice of the touch slot: it is attested by the device certificate the
// token lists, with touch policy always, or its attestation does not verify against the roots in hand (a
// problem with the roots, which the report names, not with the slot). A key with no attestation, or made with
// another touch policy, is not usable: it is someone's other key. It looks at no other key.
func TouchUsable(k hwkey.Key, anchors *pivattest.Anchors, now time.Time) bool {
	if k == nil || anchors == nil || anchors.Roots == nil {
		return false
	}
	chain, err := mfatouch.Chain(union(k), k.Public(), k.Public())
	if err != nil {
		return false
	}
	touchC, deviceC, _, err := decode(chain)
	if err != nil {
		return false
	}
	_, _, why, _ := pivattest.VerifyPair(*anchors, deviceC, touchC, touchC, now)
	return why == "" || why == "touch_slot_chain"
}

// ChooseTouch is the slot the touch key is in, with the key opened there. want is --touch-slot, configured the
// slot the config's touch_key names; either is taken as it is. Without one: 9c if it holds a usable touch key,
// else a retired slot that does, else the first slot that holds no key libykcs11 lists (which may still hold a
// key it cannot list: see Advice), else 9c, every slot in use. open returns the key in a slot or why it
// has none; holds is set for each slot opened.
func ChooseTouch(want, configured string, open func(slot string) (hwkey.Key, string), usable func(hwkey.Key) bool,
	doubt func(slot string) bool, holds map[string]bool) (slot string, k hwkey.Key, why string) {
	if doubt == nil {
		doubt = func(string) bool { return false }
	}
	type tried struct {
		k   hwkey.Key
		why string
	}
	seen := map[string]tried{}
	try := func(s string) tried {
		if t, ok := seen[s]; ok {
			return t
		}
		k, why := open(s)
		seen[s] = tried{k, why}
		// A slot that could not be read is in use, as one that holds a key is.
		holds[s] = k != nil || doubt(s)
		return seen[s]
	}
	for _, fixed := range []string{want, configured} {
		if fixed == "" {
			continue
		}
		t := try(fixed)
		if t.k == nil || !usable(t.k) {
			// Every other slot is read too, so the advice only offers a slot that was looked at.
			for _, s := range TouchSlots {
				try(s)
			}
		}
		return fixed, t.k, t.why
	}
	for _, s := range TouchSlots {
		if t := try(s); t.k != nil && usable(t.k) {
			return s, t.k, ""
		}
	}
	for _, s := range TouchSlots {
		if !holds[s] {
			return s, nil, seen[s].why
		}
	}
	return "9c", seen["9c"].k, ""
}
