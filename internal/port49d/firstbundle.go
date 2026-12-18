package port49d

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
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
// the service's inventory is compared with nothing. err is why one that was there can't be used.
func lastFile(cfg config.Config) (f movedFrom, ok bool, err error) {
	last, err := readLastRun(cfg)
	switch {
	case errors.Is(err, fs.ErrNotExist):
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

// sayMoved is the start's line on f, or on why it can't be used.
func sayMoved(cfg config.Config, f movedFrom, ok bool, err error) {
	proc, url := procOf(cfg), cfg.InventoryService.URL
	switch {
	case ok:
		limits := "inventory.max_removed_percent and inventory.max_connection_changes allow"
		if proc == "port49-broker" {
			limits = "inventory.max_removed_percent allows"
		}
		fmt.Fprintf(stderr, "%s: inventory: the last run used an inventory_file, so this start goes on with its %s. %s compares the first "+
			"inventory from %s with them and takes it if %s the changes\n", proc, countOf(len(f.inv.Devices), "device"), proc, url, limits)
	case err != nil:
		fmt.Fprintf(stderr, "%s: inventory: the last run used an inventory_file, but its saved copy can't be used (%s). So %s takes the "+
			"first inventory from %s without the limit on removed devices. Compare the devices it has now with your old file\n",
			proc, oneLine(quotesCut{err}), proc, url)
	}
}

// refusedFirst is the line that the service's first inventory, inv, is not taken for err.
func (r *reloader) refusedFirst(old *policy.Policy, inv admission.Inventory, err error) string {
	line := redactedLine(err, []*policy.Policy{old})
	if r.procName() == "port49-broker" {
		line = brokerWording(line)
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
		"inventory_file it used before. Logins go on as before, but nothing that you change in your source of truth applies, so a stolen "+
		"device that you remove there stays in port49. The reason: %s.%s", r.procName(), line, missing)
}

// tookService ends the time on the old file; same says that the service's inventory has the same devices.
func (r *reloader) tookService(same bool) {
	if !r.onFile {
		return
	}
	r.onFile = false
	if same {
		r.sayf("inventory: port49-inventory has the same devices as the inventory_file used before; %s uses bundle %d from it now\n",
			r.procName(), r.seq)
	}
}
