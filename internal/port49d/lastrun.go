package port49d

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/policy"
)

// This file keeps the policy and the inventory_file that port49d has in force, and which file it refused last, so that a
// restart doesn't take a file that port49d refused while it ran (spec §10, decision 65). Only a file with exactly the refused
// bytes counts. Everything else, and a copy that can't be used, starts from the files on disk.

// lastRunVersion is the version of the record. One of another version is passed over.
const lastRunVersion = 1

type lastRun struct {
	Version   int      `json:"version"`
	Policy    keptFile `json:"policy"`
	Inventory keptFile `json:"inventory"` // empty once an inventory from inventory.service is in force
}

// keptFile is one of the two: the version in force, which the copy must have, and the file refused since.
type keptFile struct {
	InForce string       `json:"in_force,omitempty"`
	Refused *refusedFile `json:"refused,omitempty"`
}

type refusedFile struct {
	Version string `json:"version"` // its sha256, as policyVersion gives it
	Why     string `json:"why"`     // redacted, as the log said it
}

func lastRunPath(cfg config.Config) string       { return keptPath(cfg, "last_run.json") }
func lastPolicyPath(cfg config.Config) string    { return keptPath(cfg, "last_policy.yaml") }
func lastInventoryPath(cfg config.Config) string { return keptPath(cfg, "last_inventory.yaml") }

// keptPath is where baselinePath keeps its file too. port49-broker keeps no policy: its start has a guard of its own.
func keptPath(cfg config.Config, name string) string {
	if procOf(cfg) == "port49-broker" {
		return filepath.Join(config.BrokerStateDir(cfg.Broker), name)
	}
	return cfg.Accounting.SpoolPath + "." + name
}

// keptIn names the setting of keptPath's directory.
func keptIn(cfg config.Config) string {
	if procOf(cfg) == "port49-broker" {
		return "broker.state_dir "
	}
	return "accounting.spool_path's directory "
}

// readKept is the file at path, which port49d wrote itself, or fs.ErrNotExist. One that another user owns or can write is
// refused: whoever could write it could decide what the next start takes.
func readKept(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxBaselineBytes {
		return nil, fmt.Errorf("%s: %d bytes, larger than the %d it is read at", path, fi.Size(), maxBaselineBytes)
	}
	raw, err := readOwnerOnly(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s: its group or others can write it (mode %04o), so port49d doesn't trust it", path, fi.Mode().Perm())
	}
	return raw, nil
}

func readLastRun(cfg config.Config) (lastRun, error) {
	var l lastRun
	raw, err := readKept(lastRunPath(cfg))
	if err != nil {
		return l, err
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		return lastRun{}, fmt.Errorf("%s: %w", lastRunPath(cfg), err)
	}
	if l.Version != lastRunVersion {
		return lastRun{}, fmt.Errorf("%s: version %d, this port49d reads %d", lastRunPath(cfg), l.Version, lastRunVersion)
	}
	return l, nil
}

// readLastPolicy is the policy of the last run, or nil if its copy is missing or isn't the one the record names.
func readLastPolicy(cfg config.Config) []byte {
	last, err := readLastRun(cfg)
	if err != nil {
		return nil
	}
	raw, err := readKept(lastPolicyPath(cfg))
	if err != nil || engine.HashOf(raw) != last.Policy.InForce {
		return nil
	}
	return raw
}

// startFiles is what a start loads. A nil policy or inventory is the file on disk.
type startFiles struct {
	policy, inventory     []byte
	policyOf, inventoryOf *refusedFile // what the copies stand in for
	// tookRefused is set where a refused file is taken, since its copy can't be used.
	tookRefused bool
	lines       []string
}

// chooseStart decides what cfg's start loads. served is the inventories it can take from the service, nil with an
// inventory_file. It never fails: without a copy that works it is the files on disk.
func chooseStart(cfg config.Config, served []admission.Inventory) startFiles {
	if cfg.Policy == nil || procOf(cfg) == "port49-broker" {
		return startFiles{}
	}
	last, err := readLastRun(cfg)
	if errors.Is(err, fs.ErrNotExist) {
		return startFiles{}
	}
	if err != nil {
		return startFiles{lines: []string{fmt.Sprintf("this start takes the files on disk. If port49d refused one of them before, it can't "+
			"tell, because it can't read its record: %s", oneLine(err))}}
	}
	var s startFiles
	var problem error
	kept := func(k keptFile, onDisk func() ([]byte, string, error), copyPath string) ([]byte, *refusedFile) {
		if k.Refused == nil {
			return nil, nil
		}
		if _, v, err := onDisk(); err != nil || v != k.Refused.Version {
			return nil, nil
		}
		raw, err := readKept(copyPath)
		if err == nil && engine.HashOf(raw) != k.InForce {
			err = fmt.Errorf("%s is not the one that was last in force", copyPath)
		}
		if err != nil && problem == nil {
			problem = err
		}
		return raw, k.Refused
	}
	s.policy, s.policyOf = kept(last.Policy, func() ([]byte, string, error) { return policyVersion(cfg.Policy.File) }, lastPolicyPath(cfg))
	if served == nil {
		s.inventory, s.inventoryOf = kept(last.Inventory, func() ([]byte, string, error) { return inventoryVersion(cfg.InventoryFile) },
			lastInventoryPath(cfg))
	}
	if s.policyOf == nil && s.inventoryOf == nil {
		return startFiles{}
	}
	if problem == nil {
		problem = s.usable(cfg, served)
	}
	say := func(what, file, inForce string, of *refusedFile) {
		if of == nil {
			return
		}
		if problem != nil {
			s.lines = append(s.lines, fmt.Sprintf("%s: this start takes %s (%s), although port49d refused it before: the copy of the last "+
				"one that worked can't be used (%s). Undo or fix the file if this was not planned. The reason then: %s", what, file, of.Version,
				oneLine(quotesCut{problem}), of.Why))
			return
		}
		s.lines = append(s.lines, fmt.Sprintf("%s: this start uses the one from the last run (%s) and not %s (%s), because port49d refused "+
			"that file and it is still the same. Correct the file, or do what the reason asks for, and port49d takes it without a restart. "+
			"The reason then: %s", what, inForce, file, of.Version, of.Why))
	}
	say("policy", policyKey(cfg)+" "+cfg.Policy.File, last.Policy.InForce, s.policyOf)
	say("inventory", "inventory_file "+cfg.InventoryFile, last.Inventory.InForce, s.inventoryOf)
	if problem != nil {
		return startFiles{tookRefused: true, lines: s.lines}
	}
	return s
}

// cannotTell is why the start that chooseStart describes may not use the policy and inventory this reports: its record of the last run
// can't be read, or the start takes a file that port49d refused because the copy of the last one can't be used. A start that
// uses the last run's copy is no doubt, and has its own line.
func (s startFiles) cannotTell() []string {
	if s.policy == nil && s.inventory == nil && len(s.lines) > 0 {
		return s.lines
	}
	return nil
}

// usable is why a start from s would fail, checked as the start checks it.
func (s startFiles) usable(cfg config.Config, served []admission.Inventory) error {
	raw, err := s.policy, error(nil)
	if raw == nil {
		if raw, err = readPolicyFile(cfg.Policy.File); err != nil {
			return err
		}
	}
	if served == nil {
		inv, _, _, err := s.loadInventory(cfg)
		if err != nil {
			return err
		}
		served = []admission.Inventory{inv}
	}
	for _, inv := range served {
		c := cfg
		c.Inventory = inv
		var pol *policy.Policy
		if pol, err = startPolicy(c, raw, "the inventory of this start"); err != nil {
			continue
		}
		keys := newLiveKeys(cfg.Secrets, cfg.KeySecretRefs)
		if cfg.Secrets.Checking() {
			// A command that reads no secret (inventory compare) looks for the key files instead.
			if errs := keys.check(pol); len(errs) == 0 {
				return nil
			} else {
				err = errs[0]
			}
			continue
		}
		if _, err = keys.build(pol); err == nil {
			return nil
		}
	}
	return err
}

// loadInventory is the inventory s starts with, its bytes and its version: the copy, or inventory_file.
func (s startFiles) loadInventory(cfg config.Config) (admission.Inventory, []byte, string, error) {
	raw := s.inventory
	if raw == nil {
		var err error
		if raw, err = readInventoryFile(cfg.InventoryFile); err != nil {
			return admission.Inventory{}, nil, "", inventoryFault(cfg, err)
		}
	}
	inv, v, err := parseInventory(cfg, raw)
	return inv, raw, v, err
}

// lastRunKeeper writes the copies and the record as port49d runs. A nil one keeps nothing.
type lastRunKeeper struct {
	cfg              config.Config
	written          lastRun // as on disk
	policyRefused    *refusedFile
	inventoryRefused *refusedFile
	inventoryRaw     []byte // the bytes last read of inventory_file, and their version
	inventoryVersion string
	failed           bool
}

// sawInventory keeps raw, inventory_file read as v, in case it comes into force.
func (k *lastRunKeeper) sawInventory(raw []byte, v string) {
	if k != nil {
		k.inventoryRaw, k.inventoryVersion = raw, v
	}
}

// refusedAs is the record of a refused version, or nil for a file that could not be read: that is no file to tell again.
func refusedAs(v, why string) *refusedFile {
	if !strings.HasPrefix(v, "sha256:") {
		return nil
	}
	return &refusedFile{Version: v, Why: why}
}

func (k *lastRunKeeper) refusedPolicy(v, why string) {
	if k != nil {
		k.policyRefused = refusedAs(v, why)
	}
}

func (k *lastRunKeeper) refusedInventory(v, why string) {
	if k != nil {
		k.inventoryRefused = refusedAs(v, why)
	}
}

// keepLastRun writes what is in force and what was refused, if either changed since it was last written.
func (r *reloader) keepLastRun() {
	k := r.lastRun
	if k == nil {
		return
	}
	pol := r.live.Load()
	broker := r.procName() == "port49-broker"
	want := lastRun{Version: lastRunVersion}
	if !broker {
		want.Policy = keptFile{InForce: pol.Source, Refused: k.policyRefused}
	}
	if r.cfg.InventoryService == nil || r.onFile {
		want.Inventory = keptFile{InForce: r.inventory, Refused: k.inventoryRefused}
	}
	if !k.failed && want.Version == k.written.Version && sameKept(want.Policy, k.written.Policy) && sameKept(want.Inventory, k.written.Inventory) {
		return
	}
	err := func() error {
		// The copies first: until the record names them, a start doesn't use them.
		if !broker && (k.failed || want.Policy.InForce != k.written.Policy.InForce) {
			if err := writeOwnerOnlyAs(keptIn(k.cfg), lastPolicyPath(k.cfg), pol.Raw()); err != nil {
				return err
			}
		}
		if v := want.Inventory.InForce; v != "" && v == k.inventoryVersion && (k.failed || v != k.written.Inventory.InForce) {
			if err := writeOwnerOnlyAs(keptIn(k.cfg), lastInventoryPath(k.cfg), k.inventoryRaw); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(want)
		if err != nil {
			return err
		}
		return writeOwnerOnlyAs(keptIn(k.cfg), lastRunPath(k.cfg), raw)
	}()
	if err == nil {
		k.written, k.failed = want, false
		return
	}
	if !k.failed {
		k.failed = true
		_ = os.Remove(lastRunPath(k.cfg)) // an old record could bring an old policy back
		if broker {
			r.sayf("port49-broker can't save the inventory that it uses (%s). It goes on. Until it can, don't move it from inventory_file to "+
				"inventory.service: it would take the service's first inventory without the limit on removed devices\n", oneLine(err))
			return
		}
		r.sayf("port49d can't save the policy and the inventory that it uses (%s). Logins go on. Until it can, a restart takes the files on "+
			"disk, also one that port49d refused\n", oneLine(err))
	}
}

func sameKept(a, b keptFile) bool {
	return a.InForce == b.InForce && (a.Refused == nil) == (b.Refused == nil) && (a.Refused == nil || *a.Refused == *b.Refused)
}

// startsUnchecked is the sentence of an inventory's refusal about a restart.
const startsUnchecked = "A port49d that starts now takes the file without this check"

// atRestart is line, a refusal, with what a restart does where port49d keeps what it has in force.
func (r *reloader) atRestart(line string) string {
	if r.lastRun == nil || r.lastRun.failed || r.procName() == "port49-broker" {
		return line
	}
	return strings.NewReplacer(
		unguardedAtStart, ". After a restart, port49d goes on with the policy it uses now, unless the file has changed. So fix or undo it now",
		unguardedAtStartBoth, ". After a restart, port49d goes on with the policy and inventory it uses now, unless the files have changed. So "+
			"fix or undo them now",
		startsUnchecked, "After a restart, port49d goes on with the inventory it uses now, unless the file has changed. A port49d that starts "+
			"for the first time takes the file without this check",
	).Replace(line)
}
