package port49d

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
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

// unreadAfterRestore refuses doc if the service's sequence went back and doc has sources that the service could not read since:
// their devices are the ones of the backup, so one that was removed after it may be back.
func unreadAfterRestore(doc *inventory.Published, d distrust) error {
	if d.wentBack == 0 || len(doc.Doc.UnreadSources) == 0 {
		return nil
	}
	names := strings.Join(doc.Doc.UnreadSources, ", ")
	return fmt.Errorf("port49-inventory was restored from an older copy while %s can't be read, so a device that you removed since, "+
		"such as a stolen one, may be back in this inventory. Logins go on with the inventory port49d has, and changes from every "+
		"source wait, removals included. Get %s working again, then port49-inventory publishes a new inventory and this ends by itself",
		names, names)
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
		if err := unreadAfterRestore(doc, d); err != nil {
			return "", err
		}
	}
	return checkConnections(r.cfg.InventoryLimits, bundle.InventoryConnectionChanges(old, base, pol, r.now()), d)
}

// mirrorConnections is checkConnections for the mirror's copy at a start, against the persisted one.
func mirrorConnections(cfg config.Config, persisted, mirror *inventory.Published, old, pol *policy.Policy) error {
	d := distrust{service: true}
	if mirror.Doc.Sequence <= persisted.Doc.Sequence {
		d.wentBack = persisted.Doc.Sequence
	} else if d.wentBack, _ = readWentBack(cfg.InventoryService.StateDir, persisted.Doc.Sequence); d.wentBack > 0 {
		// Noticed before this start, and the service's sequence has passed the one in force since. startDocument says a file
		// that can't be read.
	} else if mirror.Doc.PolicySHA256 == pol.Source {
		return nil
	}
	err := unreadAfterRestore(mirror, d)
	if err == nil {
		_, err = checkConnections(cfg.InventoryLimits, bundle.ConnectionChanges(old, pol, coldNow()), d)
	}
	if err != nil && d.wentBack > 0 {
		// The start goes on from the persisted copy, and the service's next document must be counted too.
		if werr := writeWentBack(cfg.InventoryService.StateDir, d.wentBack); werr != nil {
			return fmt.Errorf("%w (state_dir %s: %s)", err, cfg.InventoryService.StateDir, oneLine(werr))
		}
	}
	return err
}

// sayAllowed says line, checkConnections' for a change let through, if there is one.
func (r *reloader) sayAllowed(line string) {
	if line != "" {
		r.sayf("%s\n", line)
	}
}

// wentBackName is the file in inventory.service.state_dir that holds reloader.wentBack. Without it, a restart of port49d
// would trust a service that port49d has seen go back, and take the old keys from it.
const wentBackName = "sequence_went_back"

// setWentBack sets r.wentBack and its file; 0 is none.
func (r *reloader) setWentBack(seq int64) {
	if seq == r.wentBack && !r.wentBackOwed || r.procName() == "port49-broker" {
		return // the broker serves no device and counts nothing
	}
	said := seq == r.wentBack
	r.wentBack = seq
	err := writeWentBack(r.cfg.InventoryService.StateDir, seq)
	r.wentBackOwed = err != nil
	switch {
	case err != nil && said:
		// Tried again, and said at the first try.
	case err != nil && seq == 0:
		r.sayf("inventory: state_dir %s: %s; port49d goes on, and at its next start it checks changes of keys itself until it "+
			"applies an inventory\n", r.cfg.InventoryService.StateDir, oneLine(err))
	case err != nil:
		r.sayf("inventory: state_dir %s: %s; port49d can't save that port49-inventory's sequence went back. Mend state_dir now: "+
			"after its next start port49d could take an old key for many devices from that service\n", r.cfg.InventoryService.StateDir, oneLine(err))
	}
}

func writeWentBack(dir string, seq int64) error {
	if seq == 0 {
		if err := os.Remove(filepath.Join(dir, wentBackName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return inventory.WriteAtomic(dir, wentBackName, []byte(strconv.FormatInt(seq, 10)+"\n"), 0o600)
}

// readWentBack is the sequence in dir's file, 0 without one. One that can't be read is inForce, with why: port49d then counts
// itself, and starts and serves as ever.
func readWentBack(dir string, inForce int64) (int64, error) {
	raw, err := fence.Read(filepath.Join(dir, wentBackName), 64, "record of the service's sequence")
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return inForce, err
	}
	seq, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || seq < 1 {
		return inForce, errors.New(wentBackName + " holds no sequence")
	}
	return seq, nil
}
