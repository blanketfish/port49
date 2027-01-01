package port49d

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/policy"
)

// startLine is a line a start says without the process's name. notice is one that refuses nobody: check-config
// prints it, and does not count it as a warning.
type startLine struct {
	text   string
	notice bool
}

func faults(texts []string) []startLine {
	out := make([]startLine, len(texts))
	for i, t := range texts {
		out[i].text = t
	}
	return out
}

func notices(texts []string) []startLine {
	out := faults(texts)
	for i := range out {
		out[i].notice = true
	}
	return out
}

// saidBy is the lines say writes, each without the process's name.
func saidBy(proc string, say func(w io.Writer)) []string {
	var b bytes.Buffer
	say(&b)
	var out []string
	for _, l := range strings.Split(b.String(), "\n") {
		if l != "" {
			out = append(out, strings.TrimPrefix(l, proc+": "))
		}
	}
	return out
}

// offlineLines is every fault and notice a start says that needs no store, no network and no secret, from the
// start's own functions, for check-config. A line a start says and this leaves out is accounted for in
// checkSays (startlines_test.go). inventoryFrom is "" for an inventory not read yet. set is openOIDC's
// answer, and oidcOK whether it opened.
func offlineLines(cfg config.Config, in startInputs, inventoryFrom string, set *oidc.Set, oidcOK bool,
	m *metrics.Metrics, now time.Time) []startLine {
	proc := procOf(cfg)
	var out []startLine
	add := func(ls []startLine) { out = append(out, ls...) }
	said := func(say func(w io.Writer)) []startLine { return faults(saidBy(proc, say)) }

	if cfg.Lab != nil || len(cfg.Notices) > 0 {
		for _, l := range saidBy(proc, func(w io.Writer) {
			if cfg.Role == config.RoleBroker {
				announceBroker(w, &cfg)
			} else {
				announce(w, &cfg)
			}
		}) {
			// config.Load's notices are advice, but for a device it refuses.
			out = append(out, startLine{l, !strings.HasPrefix(l, "LAB MODE") && !strings.HasPrefix(l, "inventory: device ")})
		}
	}
	add(zoneLines(cfg))
	// A policy that did not load is a refusal, and what it does is not known.
	if in.pol == nil && cfg.Policy != nil {
		return out
	}
	var live *policy.Live
	if in.pol != nil {
		live = policy.NewLive(in.pol)
		add(policyLines(in.pol, now))
		add(absentScopeLines(in.pol))
		add(findingLines(in.pol, in.pol.JunosLoginsRefused()))
		add(said(func(w io.Writer) { reportFailClosed(w, proc, in.pol, in.pol.FailClosedCompositions(now), m) }))
		add(said(func(w io.Writer) { reportAdmins(w, proc, in.pol, m) }))
		if cfg.Role == config.RoleDaemon {
			add(notices(keyset.Notices(in.pol.KeySets(), now)))
		}
	}
	add(faults(configWarnings(cfg, in.pol, inventoryFrom, now)))
	add(faults(noLoginWarning(cfg)))
	add(faults(platformWarnings(cfg, in.pol)))
	add(notices(startHiddenNames(cfg, in.pol)))
	if in.broker != nil {
		add(faults(brokerWarnings(cfg, in.broker, now)))
		add(faults(bundleFault(cfg.Broker)))
		if w := issueTouchX509Notice(cfg); w != "" {
			add(notices([]string{w}))
		}
		if cs := cfg.Broker.CertificateStatus; cs != nil && !cs.Disabled {
			if ccfg, err := brokerStatusConfig(cfg, in.broker.anchors()); err == nil { // a refusal otherwise
				for _, l := range coverLines(in.broker.anchors(), ccfg, cs.OnUnavailable) {
					out = append(out, startLine{l, ccfg.OCSP != nil})
				}
			}
		}
	}
	if cfg.Broker != nil && in.pol != nil {
		add(said(func(w io.Writer) { sayUnmappedGroups(w, proc, cfg, in.pol) }))
		add(said(func(w io.Writer) { announceWorkloadIdentities(w, proc, cfg, in.pol) }))
		add(said(func(w io.Writer) { announceServiceAccountIdentities(w, proc, cfg, in.pol) }))
		if oidcOK {
			add(faults(verifierFaults(cfg, set, in.pol, now)))
		}
	}
	if cfg.Role == config.RoleDaemon {
		if in.tls != nil {
			add(faults(tlsWarnings(*cfg.TLSListener, in.tls.leaf, in.tls.anchors, now)))
			unid := (&tlsListener{cfg: *cfg.TLSListener}).rule().Unidentifiable(inventoryDevices(cfg, live))
			for _, name := range slices.Sorted(maps.Keys(unid)) {
				add(faults([]string{unidentifiableLine(name, unid[name])}))
			}
		}
		add(said(func(w io.Writer) { sayUnserved(w, cfg, live) }))
	}
	return out
}

// verifierFaults is what the policy asks for that this broker can't verify: a second factor at a login, and a
// key touch for an admin operation.
func verifierFaults(cfg config.Config, set *oidc.Set, pol *policy.Policy, now time.Time) []string {
	b := &broker.Broker{Identity: set}
	if id := cfg.Broker.Identity; id != nil {
		// A roots file that can't be used has its own warning.
		b.PerLoginMFA = loadPerLoginMFAUnder(procOf(cfg), id.PerLoginMFA, false, func(string, ...any) {})
	}
	var out []string
	if l := b.MFAUnavailable(pol, now); l != "" {
		out = append(out, "broker: "+l)
	}
	if l := b.AdminTouchLine(pol); l != "" {
		out = append(out, l)
	}
	return out
}

// bundleFault is loadCABundle's line for a bundle no client is sent.
func bundleFault(bc *config.BrokerConfig) []string {
	certPEM, err := keyfile.ReadCertificate(bc.TLSCertFile)
	if err != nil {
		return nil // a refusal
	}
	var cert tls.Certificate
	for rest := certPEM; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			cert.Certificate = append(cert.Certificate, blk.Bytes)
		}
	}
	if len(cert.Certificate) == 0 {
		return nil // a refusal
	}
	var said []string
	if _, refused := loadCABundle(bc.TLSCABundleFile, cert, func(format string, args ...any) {
		said = append(said, fmt.Sprintf(format, args...))
	}); !refused {
		return nil
	}
	return said
}
