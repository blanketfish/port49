package port49d

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/policy"
)

// startInputs is what a start reads before any store (check-config proposal §5): the only place runOnce and
// runBroker take the policy, the device keys, the broker's TLS material and the RFC 9887 files from.
type startInputs struct {
	pol      *policy.Policy // nil with neither broker: nor policy:
	keys     *liveKeys      // nil for port49-broker and with no policy
	keyBuild keyBuild       // keys' first build; the caller puts it
	broker   *brokerFiles   // nil with no broker: block
	tls      *tlsRead       // nil with no tls_listener
}

// tlsRead is the RFC 9887 listener's files, read once, and their joint hash.
type tlsRead struct {
	files tlsFiles
	sum   [32]byte
	// The server certificate, client_ca_file's CAs and intermediates_file's, in check mode alone: the listener
	// parses its own.
	leaf            *x509.Certificate
	anchors, inters []*x509.Certificate
}

// brokerFiles is the broker's server pair and trust anchors. In check mode cert is zero.
type brokerFiles struct {
	cert     tls.Certificate
	leaf     *x509.Certificate // the server certificate, nil in check mode when it was refused
	human    namedAnchor       // its cert nil for a broker with no x509 verifier
	workload *namedAnchor      // nil without broker.identity.machines[].trust_anchor_file
}

// anchors are the CAs the broker checks certificates against: people's, then workloads'.
func (f *brokerFiles) anchors() []namedAnchor {
	var out []namedAnchor
	if f.human.cert != nil {
		out = append(out, f.human)
	}
	if f.workload != nil {
		out = append(out, *f.workload)
	}
	return out
}

// readBrokerFiles is the broker's TLS pair and anchor reads, with the refusals and wraps buildBroker has
// always had. With check, the pair is keyfile.CheckX509KeyPair and the anchors are read as at a start
// (they are public), and every fault is returned, not the first.
func readBrokerFiles(cfg config.Config, check bool) (*brokerFiles, []error) {
	bc := cfg.Broker
	if bc == nil {
		return nil, nil
	}
	f := &brokerFiles{human: namedAnchor{key: "broker.client_ca_file", file: bc.ClientCAFile}}
	if id := bc.Identity; id != nil && !id.Shorthand {
		f.human.key = "broker.identity.humans[].trust_anchor_file"
	}
	var errs []error
	wrapTLS := func(err error) error {
		if bc.ClientCAFile == "" {
			// An OIDC-only broker has no client_ca_file to name (plan 7h).
			return fmt.Errorf("broker TLS files (tls_cert_file %s, tls_key_file %s; an OIDC-only "+
				"broker has no x509 verifier): %w", bc.TLSCertFile, bc.TLSKeyFile, err)
		}
		return fmt.Errorf("broker TLS files (tls_cert_file %s, tls_key_file %s, client_ca_file %s): %w",
			bc.TLSCertFile, bc.TLSKeyFile, bc.ClientCAFile, err)
	}
	var pairErr error
	if check {
		if f.leaf, pairErr = keyfile.CheckX509KeyPair(bc.TLSCertFile, bc.TLSKeyFile); pairErr != nil && bc.ClientCAFile != "" {
			pairErr = fmt.Errorf("broker: server certificate: %w", pairErr) // as broker.LoadTLSAnchor wraps it
		}
	} else if bc.ClientCAFile != "" {
		f.cert, f.human.cert, pairErr = broker.LoadTLSAnchor(bc.TLSCertFile, bc.TLSKeyFile, bc.ClientCAFile)
	} else {
		f.cert, pairErr = keyfile.LoadX509KeyPair(bc.TLSCertFile, bc.TLSKeyFile)
	}
	if pairErr != nil {
		errs = append(errs, wrapTLS(pairErr))
		if !check {
			return nil, errs
		}
	} else if !check {
		f.leaf, _ = x509.ParseCertificate(f.cert.Certificate[0]) // it parsed when the pair loaded
	}
	if check && bc.ClientCAFile != "" {
		a, err := broker.ReadAnchor(bc.ClientCAFile)
		if err != nil {
			errs = append(errs, wrapTLS(fmt.Errorf("broker: client_ca_file: %w", err)))
		}
		f.human.cert = a
	}
	if wf := bc.WorkloadCAFile; wf != "" {
		wa, err := broker.ReadAnchor(wf)
		if err != nil {
			errs = append(errs, fmt.Errorf("broker.identity.machines[].trust_anchor_file %s: %w", wf, err))
			if !check {
				return nil, errs
			}
		} else {
			w := namedAnchor{key: "broker.identity.machines[].trust_anchor_file", file: wf, cert: wa}
			if err := distinctAnchors(f.human, w); err != nil {
				errs = append(errs, err)
				if !check {
					return nil, errs
				}
			}
			f.workload = &w
		}
	}
	return f, errs
}

// preflight compiles the policy against cfg.Inventory (loadPolicy), then reads the broker's files, builds the
// device keys and reads the RFC 9887 files, in that order. In a start it returns at the first fault and says
// what loadPolicy's callers said (sayPolicy, sayFailClosed, keyset.Notices); with check (cfg.Secrets a checking
// resolver) it says nothing, stops after a policy fault, and returns every fault of the rest, with trustOf
// run on the RFC 9887 CA files too. A device-key fault is wrapped "<policyKey> <file>: %w".
func preflight(cfg config.Config, inventoryFrom string, check bool, m *metrics.Metrics) (startInputs, []error) {
	var in startInputs
	if cfg.Policy != nil {
		pol, err := loadPolicy(cfg, inventoryFrom)
		if err != nil {
			return in, []error{err}
		}
		in.pol = pol
		linePolicy.Store(pol)
		if !check {
			now := time.Now()
			sayPolicy(procOf(cfg), pol, now)
			sayFailClosed(procOf(cfg), pol, now, m)
			reportAdmins(stderr, procOf(cfg), pol, m)
		}
	}
	if !check {
		warnings := append(configWarnings(cfg, in.pol, inventoryFrom, time.Now()), noLoginWarning(cfg)...)
		if in.pol == nil || cfg.Role == config.RoleBroker {
			// With a policy port49d says these as it writes their records (genericRecorder).
			warnings = append(warnings, platformWarnings(cfg, in.pol)...)
		}
		for _, w := range warnings {
			fmt.Fprintf(stderr, "%s: %s\n", procOf(cfg), w)
		}
		for _, l := range startHiddenNames(cfg, in.pol) {
			fmt.Fprintf(stderr, "%s: %s\n", procOf(cfg), l)
		}
	}
	var errs []error
	if cfg.Broker != nil {
		files, berrs := readBrokerFiles(cfg, check)
		if len(berrs) > 0 {
			if !check {
				return in, berrs
			}
			errs = append(errs, berrs...)
		}
		in.broker = files
	}
	// The device keys in force: the policy's, each secret read now and at every reload (decision 53).
	// port49-broker serves no device: no keys.
	if in.pol != nil && cfg.Role == config.RoleDaemon {
		in.keys = newLiveKeys(cfg.Secrets, cfg.KeySecretRefs)
		if check {
			for _, err := range in.keys.check(in.pol) {
				errs = append(errs, fmt.Errorf("%s %s: %w", policyKey(cfg), cfg.Policy.File, err))
			}
		} else {
			kb, err := in.keys.build(in.pol)
			if err != nil {
				return in, []error{fmt.Errorf("%s %s: %w", policyKey(cfg), cfg.Policy.File, err)}
			}
			in.keyBuild = kb
			// spec §10: a version whose retire_after has passed, an accept version with none, said at
			// start as config's notices were.
			for _, n := range keyset.Notices(in.pol.KeySets(), time.Now()) {
				fmt.Fprintf(stderr, "%s: %s\n", procOf(cfg), n)
			}
		}
	}
	if tc := cfg.TLSListener; tc != nil {
		files, sum, err := readTLSFiles(*tc, check)
		var leaf *x509.Certificate
		var anchors, inters []*x509.Certificate
		if err == nil && check {
			if leaf, err = keyfile.Leaf(files.cert); err != nil {
				err = tlsPairFault(*tc, err)
			} else {
				anchors, inters, err = trustOf(*tc, files) // the error names the file it is about
			}
		}
		if err != nil {
			if !check {
				return in, []error{err}
			}
			errs = append(errs, err)
		} else {
			in.tls = &tlsRead{files: files, sum: sum, leaf: leaf, anchors: anchors, inters: inters}
		}
	}
	return in, errs
}
