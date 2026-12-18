package port49d

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/acct"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/secretref"
)

// checkConfigCmd is `<bin> check-config [--config FILE] [--as-root]`: every offline check a start makes,
// through the start's own functions, without reading a secret, waiting for etcd or binding a port. Exit 0 with
// no refusal, 1 with any (a root run without --as-root included), 2 for usage.
func checkConfigCmd(bin string, role config.Role, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(bin+" check-config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", defaultCfg, "path to the config file")
	asRoot := fs.Bool("as-root", false, "run as root, for a "+bin+" that runs as root")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintf(stderr, "usage: %s check-config [--config FILE] [--as-root]\n", bin)
		return 2
	}
	if fence.Geteuid() == 0 && !*asRoot {
		fmt.Fprintf(stderr, "%s check-config: you are running this as root. The check tests whether the user running "+
			"it may use each file, so as root its answers would be wrong for the service. Run it as the service's "+
			"user, e.g. sudo -u %s %s check-config --config %s, or pass --as-root if your %s runs as root\n",
			bin, bin, bin, *cfgPath, bin)
		return 1
	}
	if checkConfig(*cfgPath, role, stdout) > 0 {
		return 1
	}
	return 0
}

// checkConfig runs the stages on cfgPath, writes the refusals, the not-checked lines and the total to out, and
// returns the refusal count.
func checkConfig(cfgPath string, role config.Role, out io.Writer) int {
	bin := procOf(config.Config{Role: role})
	res := secretref.NewChecking()
	cfg, err := config.LoadWith(cfgPath, role, res)
	var refusals []error
	var warnings []string
	var noCopy bool
	if err != nil {
		refusals = append(refusals, err)
	} else {
		refusals, warnings, noCopy = checkStages(cfg)
	}
	for _, err := range refusals {
		fmt.Fprintf(out, "%s: %s\n", bin, err)
	}
	var not []string
	if err == nil {
		not = notChecked(cfg, noCopy)
		// Not a refusal: a start goes on without the roots, but says admin calls are refused.
		if w := attestationRootsWarning(cfg); w != "" {
			warnings = append(warnings, w+"; this does not stop the broker starting")
		}
	}
	for _, w := range warnings {
		fmt.Fprintf(out, "%s check-config: warning: %s\n", bin, w)
	}
	for _, l := range not {
		fmt.Fprintf(out, "%s check-config: not checked (%s\n", bin, l)
	}
	count := func(n int, word string) string {
		if n != 1 {
			word += "s"
		}
		return fmt.Sprintf("%d %s", n, word)
	}
	n := len(refusals)
	total, verdict := count(n, "refusal"), "the offline checks pass"
	if len(warnings) > 0 {
		total += ", " + count(len(warnings), "warning")
		verdict = "a start would go on: read each warning above"
	}
	if n > 0 {
		verdict = "a start would fail: fix each refusal above"
	}
	fmt.Fprintf(out, "%s check-config: %s, %d not checked; %s\n", bin, total, len(not), verdict)
	return n
}

// checkStages is what runs after a config that loads: the inventory (a fault ends the stages), then the
// independent checks, each fault reported. warnings are the faults a start goes on with, in its words. noCopy
// is an inventory service with no persisted copy.
func checkStages(cfg config.Config) (errs []error, warnings []string, noCopy bool) {
	inventoryFrom := "inventory_file " + cfg.InventoryFile
	if svc := cfg.InventoryService; svc == nil {
		if cfg.Policy != nil {
			inv, _, err := fencedInventory(cfg)
			if err != nil {
				return []error{err}, nil, false
			}
			cfg.Inventory = inv
		}
	} else {
		keys, err := config.VerifyKeys(svc.VerifyKeyFiles)
		if err == nil {
			if err = inventory.CheckClient(svc.URL, svc.CAFile, svc.TLSCertFile, svc.TLSKeyFile); err != nil {
				err = fmt.Errorf("inventory.service: %w", err)
			}
		}
		var p *inventory.Published
		if err == nil {
			p, err = readPersisted(svc.StateDir, keys)
		}
		if err != nil {
			return []error{err}, nil, false
		}
		if p != nil {
			cfg.Inventory = p.Inv
			inventoryFrom = fmt.Sprintf("the inventory service's bundle %d", p.Doc.Sequence)
		} else {
			noCopy = true
		}
	}
	if cfg.Role == config.RoleDaemon {
		if err := acct.CheckSpool(cfg.Accounting.SpoolPath); err != nil {
			errs = append(errs, err)
		}
		if cfg.Broker != nil {
			if _, err := readRevocations(cfg.Broker.RevocationsFile); err != nil {
				errs = append(errs, fmt.Errorf("broker.revocations_file %s: %w", cfg.Broker.RevocationsFile, err))
			}
		}
	} else if cfg.Broker != nil {
		if err := ownStateDir(cfg.Broker.StateDir); err != nil {
			errs = append(errs, fmt.Errorf("broker.state_dir: %w", err))
		} else if err := writableStateDir(cfg.Broker.StateDir); err != nil {
			errs = append(errs, err)
		}
	}
	m := metrics.New(prometheus.NewRegistry())
	now := time.Now()
	in, perrs := preflight(cfg, inventoryFrom, true, m)
	errs = append(errs, perrs...)
	errs = append(errs, checkEtcdFiles(cfg, now)...)
	if noCopy {
		inventoryFrom = "" // nothing read, which is no empty inventory
	}
	// A policy that did not load is a refusal, and what it defines is not known.
	if in.pol != nil || cfg.Policy == nil {
		warnings = append(configWarnings(cfg, in.pol, inventoryFrom), platformWarnings(cfg, in.pol)...)
	}
	if in.broker != nil {
		warnings = append(warnings, brokerWarnings(cfg.Broker, in.broker, now)...)
	}
	if in.tls != nil {
		warnings = append(warnings, tlsWarnings(*cfg.TLSListener, in.tls.leaf, in.tls.anchors, now)...)
	}
	if cfg.Broker != nil {
		if d := cfg.Broker.Directory; d != nil {
			err := directory.CheckCredentials(d.Bind, func(ref string) error {
				return cfg.CheckSecret("broker.directory.bind.password_secret_ref", ref)
			})
			if err != nil {
				errs = append(errs, fmt.Errorf("config: %w", err))
			}
		}
		if _, err := openOIDC(cfg, brokerStateDir(cfg), m, func(string, ...any) {}); err != nil {
			errs = append(errs, err)
		}
	}
	return errs, warnings, noCopy
}

// notChecked is the not-checked lines, each without its "<bin> check-config: not checked (" lead, in the order
// of the plan: the env: references, etcd, the inventory service, the issuing CA, the binds.
func notChecked(cfg config.Config, noCopy bool) []string {
	var l []string
	for _, at := range cfg.Secrets.Unchecked() {
		l = append(l, "an env: reference; the service reads it from its own environment, which this shell can't see): "+at)
	}
	switch {
	case cfg.Role == config.RoleBroker:
		l = append(l, "needs etcd): etcd's version, the etcd users' permissions (port49d store-roles), the stored "+
			"revocations, whether the store was restored from a backup, and the issuing CA the store has on record")
	case cfg.Stores.Session.Backend == config.BackendEtcd:
		l = append(l, "needs etcd): etcd's version, the etcd users' permissions (port49d store-roles), the stored "+
			"revocations, whether the store was restored from a backup, and this policy against the last one accepted")
	}
	if cfg.InventoryService != nil {
		l = append(l, "needs the inventory service): fetching the inventory, and the copy in mirror_dir")
		if noCopy {
			l = append(l, "needs the inventory service): the policy against the inventory, because state_dir has no "+
				"saved copy of it yet")
		}
	}
	if cfg.Broker != nil && cfg.Broker.Identity != nil && cfg.Broker.Identity.Issuance != nil {
		l = append(l, "reads the CA's private key): the issuing CA. A start logs any problem with it and starts anyway")
	}
	binds := []string{"metrics_listen " + cfg.MetricsListen}
	if cfg.Listen != "" && cfg.Role == config.RoleDaemon {
		binds = append(binds, "listen "+cfg.Listen)
	}
	if cfg.TLSListener != nil {
		binds = append(binds, "tls_listener.listen "+cfg.TLSListener.Listen)
	}
	if cfg.Broker != nil {
		binds = append(binds, "broker.listen "+cfg.Broker.Listen)
	}
	return append(l, "needs to open the port): "+strings.Join(binds, ", "))
}
