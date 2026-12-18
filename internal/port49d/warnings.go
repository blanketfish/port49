package port49d

import (
	"crypto/x509"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/printsafe"
)

// The faults a start goes on with, each one line without the process's name. The start says them on stderr and
// check-config prints the same words as a warning (spec §12, "Warnings at a start").

// configWarnings is what port49d.yaml or port49-broker.yaml, the policy and the inventory say together that the
// operator can't have meant. pol is nil with no policy; inventoryFrom names where cfg.Inventory came from, ""
// for one not read yet.
func configWarnings(cfg config.Config, pol *policy.Policy, inventoryFrom string, now time.Time) []string {
	var out []string
	if inventoryFrom != "" && len(cfg.Inventory.Devices) == 0 {
		w := inventoryFrom + " lists no devices, so port49d refuses every device that connects. "
		if cfg.Role == config.RoleBroker {
			w = inventoryFrom + " lists no devices, so this broker can issue no login. "
		}
		switch {
		case cfg.InventoryService != nil:
			w += "Check the source port49-inventory reads"
		case cfg.Policy == nil && cfg.Role == config.RoleDaemon:
			// With a policy the file is watched.
			w += "Add your devices to it, then restart port49d " + advice.StoreFirst
		default:
			w += "Add your devices to it"
		}
		out = append(out, w)
	}
	if b := cfg.Broker; b != nil && b.Identity != nil && b.Identity.PerLoginMFA != nil && b.Identity.PerLoginMFA.IdPMFA &&
		pol != nil {
		switch {
		case !pol.AsksMFA():
			out = append(out, "broker.identity.per_login_mfa.idp_mfa is set, but the policy asks nobody for a second factor "+
				"at login. Add per_login_mfa to the policy's defaults, a role or a scope to ask for one")
		case len(cfg.Inventory.Devices) > 0 && !asksAPerson(pol, now):
			out = append(out, "broker.identity.per_login_mfa.idp_mfa is set, but the policy's per_login_mfa covers no device "+
				"a person can log in to now, so nobody is asked for a second factor at login. Check which devices the role "+
				"or the scope it is on covers, and who has the role")
		}
	}
	return out
}

// asksAPerson reports whether a login by someone with a grant now is asked for a second factor. A device refused
// because its levels share no method counts: the policy asks there, and its own line says what is wrong.
func asksAPerson(pol *policy.Policy, now time.Time) bool {
	if len(pol.MFADisjoint()) > 0 {
		return true
	}
	for _, d := range pol.MFARequirements(now) {
		if slices.ContainsFunc(d.Requirements, func(r policy.MFARequirement) bool { return !r.Machine }) {
			return true
		}
	}
	return false
}

// platformWarnings is one line per platform in the inventory that port49 has no adapter for, with its count of
// devices and no device's name.
func platformWarnings(cfg config.Config, pol *policy.Policy) []string {
	count := map[string]int{}
	if pol != nil {
		for _, d := range pol.GenericDevices() {
			count[d.Platform]++
		}
	} else {
		for _, d := range cfg.Inventory.Devices {
			if d.Platform != "" && !platform.Known(d.Platform) {
				count[d.Platform]++
			}
		}
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(count)) {
		w := unknownPlatform(name, count[name], pol)
		if pol != nil {
			w = platform.RedactQuoted(pol.Redactions(), w) // stderr is a log, and the name is the inventory's text
		}
		out = append(out, w)
	}
	return out
}

// unknownPlatform is the line about one such platform, for check-config, the start and a reload.
func unknownPlatform(name string, devices int, pol *policy.Policy) string {
	known := platform.Names()
	if pol != nil {
		known = pol.AdaptedPlatforms()
	}
	// What the device gets (platform.Generic with a policy, author.Handler's services with none), then both ways
	// out: a name that is right must not be traded for a wrong one port49 knows.
	gets := "port49 sends its %d device(s) no privilege level, and some devices then refuse the login"
	keep := "keep it and define it under platforms: in the policy"
	if pol == nil {
		gets = "port49 accepts only the shell service from its %d device(s) and refuses the login of one that asks for another"
		keep = "keep it: only a policy can define another platform"
	}
	cond := "it is another name for one of " + strings.Join(known, ", ")
	if near := platform.Nearest(name, known); near != "" {
		cond = "you meant " + near
	}
	name = printsafe.Line(name, 100)
	return fmt.Sprintf("platform %s is not one port49 knows, so "+gets+". If %s, correct the platform in the inventory; "+
		"if %s is right, %s", name, devices, cond, name, keep)
}

// serverCertWarning is the broker's server certificate outside its validity, or "".
func serverCertWarning(leaf *x509.Certificate, file string, now time.Time) string {
	switch {
	case leaf == nil:
	case now.After(leaf.NotAfter):
		return fmt.Sprintf("broker: server certificate expired at %s (tls_cert_file %s); logins will fail until you "+
			"replace it and restart "+advice.StoreFirst, leaf.NotAfter.UTC().Format(time.RFC3339), file)
	case now.Before(leaf.NotBefore):
		return fmt.Sprintf("broker: server certificate is not valid until %s (tls_cert_file %s); logins will fail "+
			"until then; check this host's clock", leaf.NotBefore.UTC().Format(time.RFC3339), file)
	}
	return ""
}

// brokerWarnings is the broker's certificates outside their validity: its own, and the CAs it checks people and
// workloads against, which the handshake refuses every certificate from.
func brokerWarnings(bc *config.BrokerConfig, f *brokerFiles, now time.Time) []string {
	var out []string
	if w := serverCertWarning(f.leaf, bc.TLSCertFile, now); w != "" {
		out = append(out, w)
	}
	ca := func(a namedAnchor, who string) {
		if a.cert == nil {
			return
		}
		name := printsafe.Line(a.cert.Subject.String(), 200)
		switch {
		case now.After(a.cert.NotAfter):
			out = append(out, fmt.Sprintf("%s %s: the CA certificate %s expired at %s, so %s signs in with a "+
				"certificate from it is refused. Put the CA's renewed certificate in the file and restart "+advice.StoreFirst,
				a.key, a.file, name, a.cert.NotAfter.UTC().Format(time.RFC3339), who))
		case now.Before(a.cert.NotBefore):
			out = append(out, fmt.Sprintf("%s %s: the CA certificate %s is not valid until %s, so %s signs in "+
				"with a certificate from it is refused until then. Check this host's clock",
				a.key, a.file, name, a.cert.NotBefore.UTC().Format(time.RFC3339), who))
		}
	}
	ca(f.human, "everyone who")
	if f.workload != nil {
		ca(*f.workload, "every workload that")
	}
	return out
}

// tlsWarnings is the TLS listener's server certificate outside its validity, and its client_ca_file holding no CA
// valid now: an old or a new CA beside the one in use is a rotation.
func tlsWarnings(tc config.TLSListenerConfig, leaf *x509.Certificate, anchors []*x509.Certificate, now time.Time) []string {
	var out []string
	switch {
	case leaf == nil:
	case now.After(leaf.NotAfter):
		out = append(out, fmt.Sprintf("tls_listener: the server certificate expired at %s: devices that check it refuse "+
			"this listener until cert_file is replaced", leaf.NotAfter.UTC().Format(time.RFC3339)))
	case now.Before(leaf.NotBefore):
		out = append(out, fmt.Sprintf("tls_listener: the server certificate is not valid until %s: devices that check it "+
			"refuse this listener until then; check this host's clock", leaf.NotBefore.UTC().Format(time.RFC3339)))
	}
	if w := noValidCA(tc.ClientCAFile, anchors, now); w != "" {
		out = append(out, w)
	}
	return out
}

// noValidCA is the line for a client_ca_file none of whose CAs is valid now, or "".
func noValidCA(file string, anchors []*x509.Certificate, now time.Time) string {
	var last, next time.Time // the last to expire, and the next to become valid
	for _, c := range anchors {
		switch {
		case now.After(c.NotAfter):
			if c.NotAfter.After(last) {
				last = c.NotAfter
			}
		case now.Before(c.NotBefore):
			if next.IsZero() || c.NotBefore.Before(next) {
				next = c.NotBefore
			}
		default:
			return ""
		}
	}
	switch {
	case !last.IsZero() && !next.IsZero():
		return fmt.Sprintf("tls_listener: no CA certificate in client_ca_file %s is valid now (the last expired at %s, the "+
			"next is not valid until %s), so every device's certificate is refused. Check this host's clock; if it is "+
			"right, put the CA's renewed certificate in the file, which is read again every reload_interval", file,
			last.UTC().Format(time.RFC3339), next.UTC().Format(time.RFC3339))
	case !next.IsZero():
		return fmt.Sprintf("tls_listener: every CA certificate in client_ca_file %s is not valid until %s or later, so "+
			"every device's certificate is refused until then. Check this host's clock", file,
			next.UTC().Format(time.RFC3339))
	case !last.IsZero():
		return fmt.Sprintf("tls_listener: every CA certificate in client_ca_file %s has expired, so every device's "+
			"certificate is refused. Put the CA's renewed certificate in the file; it is read again every "+
			"reload_interval", file)
	}
	return ""
}
