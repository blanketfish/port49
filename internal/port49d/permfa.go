package port49d

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/pivattest"
	"github.com/blanketfish/port49/internal/policy"
)

// maxAttestationRootsBytes bounds attestation_roots_file: a few PEM
// certificates, never a bundle of a system's.
const maxAttestationRootsBytes = 1 << 20

// maxCAFileBytes bounds an OIDC verifier's ca_file, a few certificates likewise.
const maxCAFileBytes = 1 << 20

// loadPerLoginMFAUnder is broker.identity.per_login_mfa resolved for the broker
// (plan 9c; decision 45), or nil when none is configured. A roots file that
// cannot be read, holds no PEM, holds a block that is not a certificate or is
// not terminated or well formed, holds a self-signed certificate that is not a
// CA, or holds no self-signed root never refuses
// the start: hardware_key_touch is then unavailable, one line names the
// file, and a mint under a requirement that accepts it alone is answered
// per_login_mfa_unavailable rather than a broker that will not start. touchRequired
// is require_hardware_key_touch: with it on, the line says that no one can log in.
func loadPerLoginMFAUnder(proc string, cfg *oidc.PerLoginMFA, touchRequired bool, say func(string, ...any)) *broker.MFAVerifiers {
	if cfg == nil {
		return nil
	}
	v := &broker.MFAVerifiers{AMR: cfg.AMR, ACRValues: cfg.ACRValues}
	if cfg.AttestationRootsFile == "" {
		return v
	}
	raw, err := readLimited(cfg.AttestationRootsFile, maxAttestationRootsBytes, "attestation roots file")
	if err == nil {
		var a pivattest.Anchors
		if a, err = pivattest.ParseAnchors(raw); err == nil {
			v.Anchors = &a
			say("broker: per_login_mfa hardware_key_touch verifies attestations against %s", cfg.AttestationRootsFile)
			return v
		}
	}
	if !(cfg.RootsDefault && !touchRequired && errors.Is(err, fs.ErrNotExist)) {
		say("broker: %s", attestationRootsFault(proc, cfg.AttestationRootsFile, err, touchRequired))
	}
	return v
}

// attestationRootsFault says, in an operator's words, that the roots file cannot be used, what that
// costs and where a missing file comes from: a tarball install that skipped share/port49/ is the usual
// cause. proc is the process running (port49-broker, or port49d with its broker inside), so the command
// named is the right one. A reload re-reads only the file at the path the process started with; naming a
// different path in the config takes a restart. It is the start's line and check-config's warning.
func attestationRootsFault(proc, path string, err error, touchRequired bool) string {
	out := fmt.Sprintf("the attestation roots file %s cannot be used (%v). Until it can, admin operations and "+
		"hardware-key touches are refused. If the file is missing, copy Yubico's roots to that path from the "+
		"server package (/usr/share/port49/yubico-piv-attestation-roots.pem) or from the tarball "+
		"(share/port49/yubico-piv-attestation-roots.pem), owned by root with mode 0644, then run "+
		"systemctl reload %s (or send it SIGHUP). If you change the setting to another path, restart %s "+
		"instead "+advice.Restart(proc == "port49d")+": a reload re-reads only the path it started with. The setting is "+
		"broker.identity.per_login_mfa.hardware_key_touch.attestation_roots_file", path, err, proc, proc)
	if touchRequired {
		out = strings.Replace(out, "Until it can, admin operations and hardware-key touches are refused.",
			"Until it can, admin operations and hardware-key touches are refused, and no one can log in: "+
				"require_hardware_key_touch is on, so the broker issues no certificate.", 1)
	}
	return out
}

// attestationRootsWarning is attestationRootsFault for the roots file cfg names, read as the start reads it,
// or "" when none is named or it loads. check-config prints it as a warning, never a refusal.
func attestationRootsWarning(cfg config.Config) string {
	if cfg.Broker == nil || cfg.Broker.Identity == nil || cfg.Broker.Identity.PerLoginMFA == nil ||
		cfg.Broker.Identity.PerLoginMFA.AttestationRootsFile == "" {
		return ""
	}
	path := cfg.Broker.Identity.PerLoginMFA.AttestationRootsFile
	raw, err := readLimited(path, maxAttestationRootsBytes, "attestation roots file")
	if err == nil {
		_, err = pivattest.ParseAnchors(raw)
	}
	if err == nil {
		return ""
	}
	touch := cfg.Broker.Identity.Issuance != nil && cfg.Broker.Identity.Issuance.RequireHardwareKeyTouch
	if cfg.Broker.Identity.PerLoginMFA.RootsDefault && !touch && errors.Is(err, fs.ErrNotExist) {
		return "" // the shipped file, and nothing asked for it
	}
	return attestationRootsFault(procOf(cfg), path, err, touch)
}

// addAttestationRootsReload makes a SIGHUP re-read the roots file. id is the identity block the process
// started with: the config file is not read again, so only the file at that path is re-read.
func (r *reloader) addAttestationRootsReload(proc string, id *oidc.Config, b *broker.Broker, pol func() *policy.Policy, say func(string, ...any)) {
	r.addHUP(func() { reloadAttestationRoots(proc, id.PerLoginMFA, b, pol, say) })
}

// reloadAttestationRoots re-reads attestation_roots_file at a SIGHUP and puts the roots in
// force, as spec §5.1.6's "add the root or intermediate to the file at attestation_roots_file,
// then reload" says. A file that cannot be read, holds no PEM or no self-signed root changes
// nothing: the roots in force stay, and one line says so, as a key file that cannot be
// read at a reload keeps the secret already held; with none in force it says admin calls stay
// refused. With no roots file configured it does nothing. b is the broker serving; its other
// verifier settings are untouched.
func reloadAttestationRoots(proc string, cfg *oidc.PerLoginMFA, b *broker.Broker, pol func() *policy.Policy, say func(string, ...any)) {
	if cfg == nil || cfg.AttestationRootsFile == "" || b == nil {
		return
	}
	raw, err := readLimited(cfg.AttestationRootsFile, maxAttestationRootsBytes, "attestation roots file")
	var a pivattest.Anchors
	if err == nil {
		a, err = pivattest.ParseAnchors(raw)
	}
	if err != nil {
		if b.AttestationRoots() == nil {
			if cfg.RootsDefault && !b.RequireHardwareKeyTouch && errors.Is(err, fs.ErrNotExist) {
				return
			}
			say("broker: SIGHUP: no attestation roots are loaded, so admin operations stay refused. %s",
				attestationRootsFault(proc, cfg.AttestationRootsFile, err, b.RequireHardwareKeyTouch))
			return
		}
		say("broker: SIGHUP: per_login_mfa.hardware_key_touch.attestation_roots_file %s: %v; keeping the "+
			"attestation roots already in force", cfg.AttestationRootsFile, err)
		return
	}
	was := 0
	if old := b.AttestationRoots(); old != nil {
		was = old.NumRoots
	}
	b.SetAttestationRoots(&a)
	say("broker: SIGHUP: per_login_mfa hardware_key_touch verifies attestations against %s; re-read: %d roots (was %d)",
		cfg.AttestationRootsFile, a.NumRoots, was)
	// What the roots now in force change about the policy in force, as at a start.
	if p := pol(); p != nil {
		if line := b.MFAUnavailable(p, time.Now()); line != "" {
			say("broker: %s", line)
		}
		if line := b.AdminTouchLine(p); line != "" {
			say("%s", line)
		}
	}
}

// readLimited reads a certificate file through the policy-file fence (fence.Read): the file and its
// directory are ours or root's alone to write, a link is followed only through directories held to
// that rule, a named pipe is refused, and more than limit bytes is refused. A file anyone else can
// replace would add a trusted root.
func readLimited(path string, limit int64, what string) ([]byte, error) {
	return fence.Read(path, limit, what)
}

// issueTouchX509Notice is the line check-config (as a notice) and the start say when require_hardware_key_touch is on
// and a certificate verifier for people is also listed: a certificate from the organization's own CA is not
// port49's to issue, so the setting cannot reach it (spec §13 decision 77 ruling 6). "" otherwise.
func issueTouchX509Notice(cfg config.Config) string {
	if cfg.Broker == nil || cfg.Broker.Identity == nil || cfg.Broker.Identity.X509AnchorFile == "" ||
		cfg.Broker.Identity.Issuance == nil || !cfg.Broker.Identity.Issuance.RequireHardwareKeyTouch {
		return ""
	}
	return "broker.identity.issuance.require_hardware_key_touch is on, and broker.identity.humans also lists a " +
		"certificate verifier (" + cfg.Broker.Identity.X509AnchorFile + "). A certificate from your own CA is not port49's to " +
		"issue, so this setting does not require a security key for it: anyone your CA gives a certificate can " +
		"sign in with it as before. Only certificates port49 issues need the key"
}
