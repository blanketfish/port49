package shapes

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/rand"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/edkey"
	"github.com/blanketfish/port49/internal/healthcheck"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/port49d"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
)

// A setting a shipped config leaves to its default is never "missing" to a subcommand: every subcommand that reads a
// port49d.yaml or port49-broker.yaml reads it as the start does, so on a host that has the package's files none of them
// says a file or setting is missing. Each is run against the shipped configs, systemd and Compose, in a tree that has the files
// the package puts there. What it does after the config is read is not looked at (most need an etcd); only that the config
// reads.
//
// A subcommand that is not in this table fails the test, so a new one is put in a row, with the words it needs to get past
// its own flags.
type subcmd struct {
	sub    string   // a word of its own that comes before --config, as in `port49d inventory compare`
	args   []string // after the subcommand's name; --config is added
	noFile bool     // reads no config file at all
}

var daemonSubcmds = map[string]subcmd{
	"init-revocations":   {},
	"revoke":             {args: []string{"--offline", "--principal", "user:nobody@example.com"}},
	"init-enrollments":   {},
	"export-enrollments": {},
	"healthcheck":        {},
	"check-config":       {},
	"inventory":          {sub: "compare", args: []string{"https://127.0.0.1:1"}},
	"key":                {noFile: true},
	"keys-diagnose":      {},
	"store-roles":        {args: []string{"--broker-config", "{broker}"}},
	"store-status":       {},
	"init-issuing-ca":    {},
	"rotate-issuing-ca":  {},
}

var brokerSubcmds = map[string]subcmd{
	"revoke":             {args: []string{"--offline", "--principal", "user:nobody@example.com"}},
	"check-config":       {},
	"init-enrollments":   {},
	"export-enrollments": {},
	"forget-issuing-ca":  {},
	"healthcheck":        {},
	"store-status":       {},
	"init-issuing-ca":    {},
	"rotate-issuing-ca":  {},
}

func TestEverySubcommandIsInTheTable(t *testing.T) {
	for _, c := range []struct {
		prog  string
		names []string
		table map[string]subcmd
	}{{"port49d", port49d.DaemonSubcommands(), daemonSubcmds}, {"port49-broker", port49d.BrokerSubcommands(), brokerSubcmds}} {
		for _, n := range c.names {
			if _, ok := c.table[n]; !ok {
				t.Errorf("%s %s is not in the table of tests/shapes/subcommands_test.go: add it, so that it is run against the shipped configs", c.prog, n)
			}
		}
		for n := range c.table {
			if !slices.Contains(c.names, n) {
				t.Errorf("%s %s is in the table and is not a subcommand", c.prog, n)
			}
		}
	}
}

// run is f with the process's stdout and stderr in a buffer, given up on after d: a command that waits for an etcd that is not
// there has said what it had to say about its config by then.
func run(t *testing.T, d time.Duration, f func() int) (string, bool) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	var mu sync.Mutex
	var buf bytes.Buffer
	copied := make(chan struct{})
	go func() { io.Copy(lockedWriter{&mu, &buf}, r); close(copied) }()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	finished := true
	select {
	case <-done:
	case <-time.After(d):
		finished = false
	}
	os.Stdout, os.Stderr = oldOut, oldErr
	if finished {
		w.Close()
		<-copied
	}
	mu.Lock()
	defer mu.Unlock()
	return buf.String(), finished
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// saysMissing is whether out says that a setting or a file the config leaves to its default is not there.
func saysMissing(out string) bool {
	for _, w := range []string{" is missing", " is not set, so the default", "is not set: "} {
		if strings.Contains(out, w) {
			return true
		}
	}
	return false
}

func TestNoSubcommandSaysADefaultIsMissingOnTheShippedConfigs(t *testing.T) {
	for _, set := range []string{"deploy/systemd/config", "deploy/compose/config"} {
		t.Run(set, func(t *testing.T) {
			tr := newTree(t)
			tr.load(set)
			dp := filepath.Join(tr.dir, "/etc/port49/port49d.yaml")
			bp := filepath.Join(tr.dir, "/etc/port49/port49-broker.yaml")
			for _, c := range []struct {
				prog, cfg string
				table     map[string]subcmd
				main      func([]string) int
			}{{"port49d", dp, daemonSubcmds, port49d.Main}, {"port49-broker", bp, brokerSubcmds, port49d.BrokerMain}} {
				for name, sc := range c.table {
					if sc.noFile {
						continue
					}
					args := []string{name}
					if sc.sub != "" {
						args = append(args, sc.sub)
					}
					args = append(args, "--config", c.cfg)
					for _, a := range sc.args {
						args = append(args, strings.ReplaceAll(a, "{broker}", bp))
					}
					out, _ := run(t, 15*time.Second, func() int { return c.main(args) })
					if saysMissing(out) {
						t.Errorf("%s %s on %s says a default is missing:\n%s", c.prog, name, set, out)
					}
				}
			}
		})
	}
}

// The readers of the raw file that a reload and a command use. Each is given a shipped config's bytes, as it reads them, and
// none may say that a setting is missing. A reader that returns an error for another reason (a daemon file with no broker:
// block has no revocations_file) is let be: only the words of a missing default are looked for.
var rawReaders = map[string]func(raw []byte, role config.Role) error{
	"MaxSessionAge":     func(raw []byte, _ config.Role) error { _, err := config.MaxSessionAge(raw); return err },
	"InventoryLimitsOf": func(raw []byte, _ config.Role) error { _, err := config.InventoryLimitsOf(raw); return err },
	"KeySecretRefsOf":   func(raw []byte, _ config.Role) error { _, err := config.KeySecretRefsOf(raw); return err },
	"SessionWarningOf":  func(raw []byte, _ config.Role) error { _, _, err := config.SessionWarningOf(raw); return err },
	"DecisionLogOf":     func(raw []byte, _ config.Role) error { _, err := config.DecisionLogOf(raw, time.Now()); return err },
	"RevocationsFile":   func(raw []byte, _ config.Role) error { _, err := config.RevocationsFile(raw); return err },
	"InventoryServiceOf": func(raw []byte, r config.Role) error {
		_, err := config.InventoryServiceOf(raw, r)
		return err
	},
	"StoresBlocksFor": func(raw []byte, r config.Role) error { _, err := config.StoresBlocksFor(raw, r); return err },
}

// readersNotInTheTable is each exported reader of bytes in internal/config that is not run above, and why.
var readersNotInTheTable = map[string]string{
	"DecodeStrict":       "decodes and refuses what needs no other file: it takes no default, for the docs check",
	"DecodeStrictBroker": "the same, under the broker's role",
	"StoresBlocks":       "the shape of stores: with no role and no defaults, for the tests of the shape",
}

func TestEveryReaderOfTheRawFileIsInTheTable(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, filepath.Join("..", "..", "internal", "config"), func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || !fn.Name.IsExported() || fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
					continue
				}
				first := fn.Type.Params.List[0]
				// Any exported function that takes bytes first, whatever the parameter is called, reads a file's bytes.
				at, ok := first.Type.(*ast.ArrayType)
				if !ok {
					continue
				}
				if id, isID := at.Elt.(*ast.Ident); !isID || id.Name != "byte" {
					continue
				}
				_, run := rawReaders[fn.Name.Name]
				_, let := readersNotInTheTable[fn.Name.Name]
				if !run && !let {
					t.Errorf("config.%s reads a config file's bytes and is not in rawReaders (tests/shapes/subcommands_test.go): add it, "+
						"so that it is run against the shipped configs; it must fill the defaults as the start does (decodeDefaulted)", fn.Name.Name)
				}
			}
		}
	}
}

func TestNoRawReaderSaysADefaultIsMissingOnTheShippedConfigs(t *testing.T) {
	for _, set := range []string{"deploy/systemd/config", "deploy/compose/config"} {
		t.Run(set, func(t *testing.T) {
			tr := newTree(t)
			tr.load(set)
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			_, pub, err := edkey.EncodeEd25519(priv)
			if err != nil {
				t.Fatal(err)
			}
			tr.write("/etc/port49/inventory-signing.pub", string(pub), 0o644)
			for file, role := range map[string]config.Role{"port49d.yaml": config.RoleDaemon, "port49-broker.yaml": config.RoleBroker} {
				raw, err := os.ReadFile(filepath.Join(tr.dir, "/etc/port49", file))
				if err != nil {
					t.Fatal(err)
				}
				bodies := [][]byte{raw}
				if set == "deploy/systemd/config" {
					// Once as shipped, and once with the inventory service switched on, as a reload reads it.
					with, err := shapetest.UseInventoryService(read(t, set+"/"+file))
					if err != nil {
						t.Fatal(err)
					}
					bodies = append(bodies, []byte(tr.move(with)))
				}
				for _, body := range bodies {
					for name, read := range rawReaders {
						if err := read(body, role); err != nil && saysMissing(err.Error()) {
							t.Errorf("config.%s on %s %s: %v", name, set, file, err)
						}
					}
				}
				if len(bodies) == 2 {
					svc, err := config.InventoryServiceOf(bodies[1], role)
					if err != nil || svc == nil || svc.CAFile == "" || len(svc.VerifyKeyFiles) == 0 {
						t.Errorf("a reload of %s %s with the service reads %+v (%v): the CA and the keys are the defaults of the start", set, file, svc, err)
					}
				}
			}
		})
	}
}

// port49-inventory's three subcommands read the file through inventory.Load (check-config), inventory.StateDirOf (sync) and
// healthcheck.MetricsListen (healthcheck). The two that read a part of the file answer what the start would.
func TestThePartialReadsOfTheInventoryConfigAgreeWithTheStart(t *testing.T) {
	for _, set := range []string{"deploy/systemd/config", "deploy/compose/config"} {
		t.Run(set, func(t *testing.T) {
			tr := newTree(t)
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key, _, err := edkey.EncodeEd25519(priv)
			if err != nil {
				t.Fatal(err)
			}
			tr.mkdir("/etc/port49-inventory/signing", 0o700)
			tr.write("/etc/port49-inventory/signing/signing.key", string(key), 0o600)
			tr.write("/etc/port49-inventory/source-token", "not-a-real-token", 0o600)
			tr.install(set+"/policy.yaml", "/etc/port49-inventory/policy.yaml")
			tr.install(set+"/policy.yaml", "/etc/port49/policy.yaml")
			path := tr.install(set+"/port49-inventory.yaml", "/etc/port49-inventory/port49-inventory.yaml")
			svc, err := inventory.Load(path)
			if err != nil {
				t.Fatalf("port49-inventory.yaml does not load: %v", err)
			}
			if dir, err := inventory.StateDirOf(path); err != nil || dir != svc.StateDir {
				t.Errorf("sync reads state_dir %q (%v), the start %q", dir, err, svc.StateDir)
			}
			if got, err := healthcheck.MetricsListen(path, inventory.DefaultMetricsListen); err != nil || got != svc.MetricsListen {
				t.Errorf("healthcheck reads metrics_listen %q (%v), the start %q", got, err, svc.MetricsListen)
			}
		})
	}
}

// The same for the two programs that share a file shape: a healthcheck of either reads the metrics_listen the start uses.
func TestTheHealthchecksOfPort49dAndTheBrokerAgreeWithTheStart(t *testing.T) {
	for _, set := range []string{"deploy/systemd/config", "deploy/compose/config"} {
		t.Run(set, func(t *testing.T) {
			tr := newTree(t)
			d, b := tr.load(set)
			dp := filepath.Join(tr.dir, "/etc/port49/port49d.yaml")
			bp := filepath.Join(tr.dir, "/etc/port49/port49-broker.yaml")
			if got, err := healthcheck.MetricsListen(dp, config.DefaultDaemonMetricsListen); err != nil || got != d.MetricsListen {
				t.Errorf("port49d healthcheck reads %q (%v), the start %q", got, err, d.MetricsListen)
			}
			if got, err := healthcheck.MetricsListen(bp, config.DefaultBrokerMetricsListen); err != nil || got != b.MetricsListen {
				t.Errorf("port49-broker healthcheck reads %q (%v), the start %q", got, err, b.MetricsListen)
			}
		})
	}
}
