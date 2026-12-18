package port49d

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/policy"
)

// This file is the move from inventory_file to inventory.service (spec §10, decision 68). The service has nothing earlier to compare its
// first inventory with, so port49d and port49-broker do it: they start on the inventory_file of their last run, and the
// service's first inventory has to pass the limits like any other change.

// movedFrom is the inventory_file that a process used in its last run, for the first start with inventory.service.
type movedFrom struct {
	inv     admission.Inventory
	raw     []byte
	version string
}

// lastFile is the inventory_file of cfg's last run. ok is false where the last run used none, or where there was no last run: then
// the service's inventory is compared with nothing. err is why one that was there can't be used. A baseline without a record is
// such a run too, since keepLastRun removes a record that it can't write, unless state_dir has an inventory of the service to start from.
func lastFile(cfg config.Config) (f movedFrom, ok bool, err error) {
	last, err := readLastRun(cfg)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if there(baselinePath(cfg)) && !there(filepath.Join(cfg.InventoryService.StateDir, persistedName)) {
			return f, false, errors.New("there is no record of it")
		}
		return f, false, nil
	case err != nil:
		return f, false, err
	case last.Inventory.InForce == "":
		return f, false, nil
	}
	path := lastInventoryPath(cfg)
	if f.raw, err = readKept(path); err != nil {
		return f, false, err
	}
	if f.version = engine.HashOf(f.raw); f.version != last.Inventory.InForce {
		return f, false, fmt.Errorf("%s is not the one that was last in force", path)
	}
	if f.inv, err = admission.ParseFile(f.raw, ""); err == nil {
		err = admission.Validate(f.inv.Devices)
	}
	if err != nil {
		return f, false, fmt.Errorf("%s: %w", path, quotesCut{err})
	}
	// With the policy that this start will use, which may be the last run's too.
	c := cfg
	c.Inventory = f.inv
	if start := chooseStart(c, []admission.Inventory{f.inv}); start.policy != nil {
		p := *c.Policy
		p.Start = start.policy
		c.Policy = &p
	}
	if c.Policy != nil {
		if _, err = loadPolicy(c, "the inventory of the last run"); err != nil {
			return f, false, err
		}
	}
	return f, true, nil
}

func there(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// sayMoved is the start's line on f, or on why it can't be used, which raises a ticket too.
func sayMoved(cfg config.Config, f movedFrom, ok bool, err error, m *metrics.Metrics) {
	proc, url := procOf(cfg), cfg.InventoryService.URL
	switch {
	case ok:
		fmt.Fprintf(stderr, "%s: inventory: the last run used an inventory_file, so this start goes on with its %s. %s compares the first "+
			"inventory from %s with them and takes it if inventory.max_removed_percent and inventory.max_connection_changes allow the changes\n", proc,
			countOf(len(f.inv.Devices), "device"), proc, url)
	case err != nil:
		m.StartTookUncheckedInventory.Set(1)
		fmt.Fprintf(stderr, "%s: inventory: %s can't compare the inventory from %s with the one from its last run (%s), so it takes it without "+
			"its limits. Devices can be missing, or have another key or address. Compare them with your old file\n",
			proc, proc, url, oneLine(quotesCut{err}))
	}
}

// refusedFirst is the line that the service's first inventory, inv, is not taken for err.
func (r *reloader) refusedFirst(old *policy.Policy, inv admission.Inventory, err error) string {
	line, goesOn := redactedLine(err, []*policy.Policy{old}), "Logins go on as before"
	if r.procName() == "port49-broker" {
		line, goesOn = brokerWording(line), "It goes on issuing tokens for them"
	}
	var gone []string
	for _, d := range old.Devices() {
		if !slices.ContainsFunc(inv.Devices, func(n admission.Device) bool { return n.Name == d.Name }) {
			gone = append(gone, d.Name)
		}
	}
	missing := ""
	if len(gone) > 0 {
		slices.Sort(gone)
		missing = fmt.Sprintf(" Not in the new inventory, perhaps under another name: %s. If you raise the limit for this, lower it again afterwards.",
			bundle.NameList(gone))
	}
	return fmt.Sprintf("inventory: %s doesn't take the first inventory from port49-inventory and goes on with the devices of the "+
		"inventory_file it used before. %s, but nothing that you change in your source of truth applies, so a stolen "+
		"device that you remove there stays in port49. The reason: %s.%s", r.procName(), goesOn, line, missing)
}

// tookService ends the time on the old file; same says that the service's inventory has the same devices.
func (r *reloader) tookService(same bool) {
	if !r.onFile {
		return
	}
	r.onFile = false
	// One from an earlier time with the service says nothing about this one.
	r.wentBackOwed = true
	r.setWentBack(0)
	if same {
		r.sayf("inventory: port49-inventory has the same devices as the inventory_file used before; %s uses bundle %d from it now\n",
			r.procName(), r.seq)
	}
}
