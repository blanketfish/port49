package port49d

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/acct"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/directory"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/oidc"
	"github.com/blanketfish/port49/internal/secretref"
)

// checkConfigCmd is `<bin> check-config [--config FILE] [--as-root]`: every offline check a start makes,
// through the start's own functions, without reading a secret, waiting for etcd or binding a port. Exit 0 with
// no refusal, 1 with any (a root run without --as-root included), 2 for usage.
func checkConfigCmd(bin string, role config.Role, defaultCfg string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(bin+" check-config", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultCfg, "The config file to check.")
	asRoot := fs.Bool("as-root", false, "Allow this to run as root. Use it only if "+bin+" itself runs as root: root can "+
		"open files that another user can't.")
	setHelp(fs, stderr)
	if !parseAll(fs, args) {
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
	out = redacted(out)
	res := secretref.NewChecking()
	cfg, err := config.LoadWith(cfgPath, role, res)
	var refusals []error
	var lines []startLine
	var noCopy bool
	var paths []config.PathUse
	if err != nil {
		refusals = append(refusals, err)
		var gone *config.DefaultsMissing
		if errors.As(err, &gone) {
			refusals, paths = gone.Missing, gone.Paths
		}
	} else if missing := config.MissingDefaults(cfg.Paths); len(missing) > 0 {
		refusals = missing
	} else {
		hideConfigValues(cfg)
		refusals, lines, noCopy = checkStages(cfg)
	}
	for _, err := range refusals {
		fmt.Fprintf(out, "%s: %s\n", bin, err)
	}
	if err == nil {
		paths = cfg.Paths
	}
	for _, u := range paths {
		fmt.Fprintf(out, "%s check-config: %s\n", bin, pathLine(u))
	}
	var not []string
	if err == nil {
		not = notChecked(cfg, noCopy)
		// Not a refusal: a start goes on without the roots, but says admin calls are refused.
		if w := capWarning(cfg); w != "" {
			lines = append(lines, startLine{text: w})
		}
		if w := attestationRootsWarning(cfg); w != "" {
			lines = append(lines, startLine{text: w + "; this does not stop the broker starting"})
		}
	}
	warnings, notices := 0, 0
	for _, l := range lines {
		if !l.notice {
			warnings++
			fmt.Fprintf(out, "%s check-config: warning: %s\n", bin, l.text)
		}
	}
	for _, l := range lines {
		if l.notice {
			notices++
			fmt.Fprintf(out, "%s check-config: notice: %s\n", bin, l.text)
		}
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
	if warnings > 0 {
		total += ", " + count(warnings, "warning")
		verdict = "a start would go on: read each warning above"
	}
	if notices > 0 {
		total += ", " + count(notices, "notice")
	}
	if n > 0 {
		verdict = "a start would fail: fix each refusal above"
	}
	fmt.Fprintf(out, "%s check-config: %s, %d not checked; %s\n", bin, total, len(not), verdict)
	return n
}

// checkStages is what runs after a config that loads: the inventory (a fault ends the stages), then the
// independent checks, each fault reported. lines are what a start says and goes on, in its words. noCopy is an
// inventory service with no persisted copy.
func checkStages(cfg config.Config) (errs []error, lines []startLine, noCopy bool) {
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
	var stateLines []startLine
	if svc := cfg.InventoryService; svc != nil {
		if path, err := inventory.CheckWritable(svc.StateDir); err != nil {
			// A start goes on: persistStart says it and the alert fires.
			stateLines = append(stateLines, startLine{text: fmt.Sprintf("inventory.service.state_dir %s: user %d can't write to %s: %s. %s "+
				"runs without it, but can't save the inventory, so it couldn't restart while port49-inventory is down. As root, give "+
				"the directory to the user %s runs as, with mode 0700", svc.StateDir, fence.Geteuid(), path, oneLine(err), procOf(cfg), procOf(cfg))})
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
	if in.broker != nil {
		if cs := cfg.Broker.CertificateStatus; cs != nil && !cs.Disabled {
			if _, err := brokerStatusConfig(cfg, in.broker.anchors()); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if in.tls != nil {
		if cs := cfg.TLSListener.CertificateStatus; cs != nil && !cs.Disabled {
			if _, err := tlsStatusConfig(*cs, append(slices.Clone(in.tls.anchors), in.tls.inters...), ""); err != nil {
				errs = append(errs, err)
			}
		}
	}
	var set *oidc.Set
	oidcOK := true
	var identityLines []startLine
	if cfg.Broker != nil {
		if d := cfg.Broker.Directory; d != nil {
			err := directory.CheckCredentials(d.Bind, func(ref string) error {
				return cfg.CheckSecret("broker.directory.bind.password_secret_ref", ref)
			})
			if err != nil {
				errs = append(errs, fmt.Errorf("config: %w", err))
			}
		}
		var err error
		if set, err = openOIDC(cfg, brokerStateDir(cfg), m, func(format string, args ...any) {
			// Keys kept from the last run are restored, or why they aren't.
			l := fmt.Sprintf(format, args...)
			identityLines = append(identityLines, startLine{l, strings.Contains(l, ": restored ")})
		}); err != nil {
			errs = append(errs, err)
			oidcOK = false
		}
	}
	return errs, slices.Concat(stateLines, offlineLines(cfg, in, inventoryFrom, set, oidcOK, m, now), identityLines), noCopy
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
		l = append(l, "needs etcd): etcd's version, etcd's size limit and how full it is, the etcd users' permissions (port49d store-roles), the stored "+
			"revocations, whether the store was restored from a backup, and the issuing CA the store has on record")
	case cfg.Stores.Session.Backend == config.BackendEtcd:
		l = append(l, "needs etcd): etcd's version, etcd's size limit and how full it is, the etcd users' permissions (port49d store-roles), the stored "+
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
		if cfg.Broker.IssuingCADir != "" {
			l = append(l, "reads the CA's private key): the issuing CA in broker.issuing_ca_dir. A start logs any problem with it "+
				"and doesn't start without a usable one, unless the CA has expired or is not valid yet")
		} else {
			l = append(l, "reads the CA's private key): the issuing CA. A start logs any problem with it and starts anyway")
		}
	}
	l = append(l, "only a running "+procOf(cfg)+" knows): its open-file limit, its HTTPS_PROXY, its saved revocation "+
		"lists, and what changed since its last run")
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

// pathLine is one path a config uses, marked when it is the default.
func pathLine(u config.PathUse) string {
	l := "path " + u.Setting + ": " + u.Path
	if u.Default {
		l += " (default)"
	}
	return l
}

// firstOf is the first of errs, or nil: a start stops at one refusal, and check-config shows them all.
func firstOf(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	return errs[0]
}
