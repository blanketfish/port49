package port49d

import (
	"errors"
	"fmt"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/policy"
)

// This file is port49d's own limit on changes of a key or transport in one inventory reload (spec §10, decision 64). For the
// service's document it counts only where the service's own count can't be trusted.

// distrust is why port49d counts the changes of an inventory itself; the zero value is an inventory_file.
type distrust struct {
	service bool
	// wentBack is the sequence in force that the service's fell back to or below: it lost its state, or got an older one
	// back. 0 is none, and then the service counted under another policy.
	wentBack int64
}

// checkConnections refuses changes over l's limit, unless they are the list that l.AllowChanges names; for that list it
// returns the line to say once it is in force.
func checkConnections(l config.InventoryLimits, changes []bundle.ConnectionChange, d distrust) (string, error) {
	if len(changes) <= l.MaxConnectionChanges {
		return "", nil
	}
	id := bundle.ChangeID(changes)
	if l.AllowChanges == id {
		return fmt.Sprintf("inventory: inventory.allow_changes %s lets this change through: %s. These logins fail until the "+
			"devices match", id, bundle.ChangesText(changes)), nil
	}
	tooMany := bundle.TooManyConnectionChanges(changes, l.MaxConnectionChanges)
	allow := fmt.Sprintf("set inventory.allow_changes: %s in port49d.yaml and send SIGHUP", id)
	const stuck = "nothing that you change in your source of truth reaches port49 now, so a stolen device that you remove there " +
		"stays in port49. Logins go on as before. The reason: "
	switch {
	case !d.service:
		return "", errors.New("nothing in this file applies now, so a stolen device that you remove from it stays in port49. " +
			"Logins go on as before. The reason: " + tooMany + ". If nobody planned this, undo the edit. If it is planned, check " +
			"the file with `port49 inventory diff`, then " + allow + ", and change the devices: their logins fail until they " +
			"match. A port49d that starts now takes the file without this check")
	case d.wentBack > 0:
		return "", fmt.Errorf(stuck+"%s. The service's sequence went back to or below %d, which is in force here, so "+
			"port49-inventory lost its state or was restored from an older copy, and it may give devices a key they no longer "+
			"have. Run `port49 inventory sync --dry-run`. If that shows held changes, let them through with `port49 inventory "+
			"sync --allow-changes` and the ID it prints. Only if it holds nothing, or you can't use the service, compare the list "+
			"with the devices. If the new keys are right, %s. If they are old keys, that stops those logins", tooMany,
			d.wentBack, allow)
	}
	return "", errors.New(stuck + tooMany + ". port49d and port49-inventory have different policies, so port49d checks this " +
		"itself. Give both the same policy. If you can't use the service and the new keys are right, " + allow +
		". If they are old keys, that stops those logins")
}

// connections is checkConnections for a reload that puts pol in force over old. base is pol's policy over old's inventory
// for a reload of both sources, and old for one of the inventory alone. doc is nil for an inventory_file.
func (r *reloader) connections(old, base, pol *policy.Policy, doc *inventory.Published) (string, error) {
	if r.procName() == "port49-broker" {
		return "", nil // it serves no device
	}
	var d distrust
	if doc != nil {
		if d = (distrust{service: true, wentBack: r.wentBack}); d.wentBack == 0 && doc.Doc.PolicySHA256 == pol.Source {
			return "", nil
		}
	}
	return checkConnections(r.cfg.InventoryLimits, bundle.InventoryConnectionChanges(old, base, pol, r.now()), d)
}

// mirrorConnections is checkConnections for the mirror's copy at a start, against the persisted one.
func mirrorConnections(cfg config.Config, persisted, mirror *inventory.Published, old, pol *policy.Policy) error {
	d := distrust{service: true}
	if mirror.Doc.Sequence <= persisted.Doc.Sequence {
		d.wentBack = persisted.Doc.Sequence
	} else if mirror.Doc.PolicySHA256 == pol.Source {
		return nil
	}
	_, err := checkConnections(cfg.InventoryLimits, bundle.ConnectionChanges(old, pol, coldNow()), d)
	return err
}

// sayAllowed says line, checkConnections' for a change let through, if there is one.
func (r *reloader) sayAllowed(line string) {
	if line != "" {
		r.sayf("%s\n", line)
	}
}
