package port49d

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/policy"
)

// This file is port49d's own limit on changes of a key or transport in one reload (spec §10, decisions 64 and 65). For the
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

// keyChangesTaken is what a reload that passed connections changes, for tookConnections.
type keyChangesTaken struct {
	allowed string // checkConnections' line for an inventory let through
	// kept is the changes that can be undone without leave: the policy's, and an inventory_file's. moved is the policy's that
	// give a device another key, back those that give it the earlier one.
	kept, moved, back []bundle.ConnectionChange
}

// connections judges the changes of keys and transports that pol makes to old. base is pol's policy over old's inventory for
// a reload of both sources, pol for one of the policy alone, and old for one of the inventory alone. doc is nil for an
// inventory_file.
func (r *reloader) connections(old, base, pol *policy.Policy, doc *inventory.Published) (keyChangesTaken, error) {
	var t keyChangesTaken
	if r.procName() == "port49-broker" {
		return t, nil // it serves no device
	}
	now := r.now()
	byPolicy, byInventory := bundle.SplitConnectionChanges(old, base, pol, now)
	var d distrust
	t.kept = byPolicy
	if doc == nil {
		t.kept = append(slices.Clone(byPolicy), byInventory...)
		_, byInventory = r.keysBefore.WaysBack(byInventory, pol, now)
	} else if d = (distrust{service: true, wentBack: r.wentBack}); d.wentBack == 0 && doc.Doc.PolicySHA256 == pol.Source {
		byInventory = nil // the service counted
	} else if err := unreadAfterRestore(doc, d); err != nil {
		return t, err
	}
	t.back, t.moved = r.keysBefore.WaysBack(byPolicy, pol, now)
	moves := bundle.KeyMoves(t.moved, pol, old.Acknowledgments())
	over := bundle.Uncovered(moves)
	l := r.cfg.InventoryLimits
	if len(over)+len(byInventory) <= l.MaxConnectionChanges {
		return t, nil
	}
	if len(over) == 0 {
		var err error
		t.allowed, err = checkConnections(l, byInventory, d)
		return t, err
	}
	id := bundle.ChangeID(byInventory)
	if len(over) <= l.MaxConnectionChanges && l.AllowChanges == id {
		l.MaxConnectionChanges = 0
		t.allowed, _ = checkConnections(l, byInventory, d)
		return t, nil
	}
	err := r.policyMovesKeys(old, pol, moves, over)
	if len(byInventory) > 0 && l.AllowChanges != id {
		err = fmt.Errorf("%w. The new inventory, which was tried with it, gives %s more another shared key or transport: %s. If "+
			"that is right too, compare this list with the devices, set inventory.allow_changes: %s in port49d.yaml and send SIGHUP",
			err, countOf(len(byInventory), "device"), bundle.ChangesText(byInventory), id)
	}
	return t, err
}

func countOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// maxMovesSaid is how many pairs of keys the refusal of a policy names.
const maxMovesSaid = 3

// policyMovesKeys refuses pol, whose changes over, of moves, are more than the limit.
func (r *reloader) policyMovesKeys(old, pol *policy.Policy, moves []bundle.KeyMove, over []bundle.ConnectionChange) error {
	var what, remedies []string
	more := 0
	for _, m := range moves {
		if m.Covers() {
			continue
		}
		if len(what) == maxMovesSaid {
			more++
			continue
		}
		what, remedies = append(what, m.Text()), append(remedies, m.Remedy())
	}
	if more > 0 {
		what = append(what, fmt.Sprintf("and %s of keys more", countOf(more, "pair")))
		remedies = append(remedies, "`port49 policy diff` prints the entries for the others")
	}
	quarantined := bundle.NewlyQuarantined(old, pol, r.now())
	access, except := "Access that this policy takes away ends anyway once port49-broker has loaded it", ""
	if len(quarantined) > 0 {
		names := make([]string, len(quarantined))
		for i, q := range quarantined {
			names[i] = q.Device
		}
		except = fmt.Sprintf(". The new policy also quarantines %s (%s). Sessions that are open there keep their old rights: end "+
			"them with `port49 revoke --principal`", countOf(len(names), "device"), bundle.NameList(names))
		access += ", except on the devices that it quarantines"
	}
	if r.cfg.Broker != nil {
		access, except = "Access that this policy takes away waits too. If that is urgent, use `port49 revoke --principal`", ""
	}
	return bundle.Over("the new policy gives %s another shared key, more than inventory.max_connection_changes (%d): %s. Their "+
		"logins would fail, so nothing of this policy applies here. %s. Other key changes, devices that it takes out of service, and "+
		"redaction wait. If nobody planned the new keys, undo the edit of key_groups. %s%s", countOf(len(over), "device"),
		r.cfg.MaxConnectionChanges, strings.Join(what, "; "), access, strings.Join(remedies, ". "), except)
}

// tookConnections remembers the keys that old gave the devices of t, now that pol is in force, and says what the policy changed.
func (r *reloader) tookConnections(t keyChangesTaken, old, pol *policy.Policy, now time.Time) {
	if r.procName() == "port49-broker" {
		return
	}
	r.keysBefore = r.keysBefore.After(t.kept, bundle.KeyRefsOf(old), pol, now)
	if t.allowed != "" {
		r.sayf("%s\n", t.allowed)
	}
	if len(t.moved) > 0 {
		r.sayf("policy: %s: %s. Logins there fail until the devices have that key. If this was wrong, undo the edit: for 24 hours "+
			"port49d takes the old key back without asking\n", haveAnotherKey(len(t.moved)), bundle.ChangesText(t.moved))
	}
	if len(t.back) > 0 {
		r.sayf("policy: %s the shared key from before again: %s\n", haveOf(len(t.back)), bundle.ChangesText(t.back))
	}
	r.judgeStartChanges()
}

func haveOf(devices int) string {
	if devices == 1 {
		return "1 device has"
	}
	return fmt.Sprintf("%d devices have", devices)
}

func haveAnotherKey(devices int) string { return haveOf(devices) + " another shared key now" }

// startChanges is the changes of keys and transports that this start brought and nobody has allowed yet.
type startChanges struct {
	changes []bundle.ConnectionChange
	acks    []policy.Acknowledgment // the policy's at the start
}

// connectionsAtStart judges the bundle that this start took against the one from before, old, as a reload would, and refuses
// nothing: it says the changes over the limit and raises port49_start_connection_changes.
func (r *reloader) connectionsAtStart(old bundle.Baseline, now time.Time) {
	if r.procName() == "port49-broker" {
		return
	}
	pol := r.live.Load()
	byPolicy, byInventory := bundle.ChangesSince(old, pol, now)
	kept := append(slices.Clone(byPolicy), byInventory...)
	if r.cfg.InventoryService != nil {
		kept = byPolicy
		if r.wentBack == 0 && r.docPolicy == pol.Source {
			byInventory = nil // the service counted
		}
	} else {
		_, byInventory = old.KeysBefore.WaysBack(byInventory, pol, now)
	}
	_, moved := old.KeysBefore.WaysBack(byPolicy, pol, now)
	r.keysBefore = old.KeysBefore.After(kept, old.KeySets, pol, now)
	changes := append(bundle.Uncovered(bundle.KeyMoves(moved, pol, old.KeyAcks)), byInventory...)
	slices.SortFunc(changes, func(a, b bundle.ConnectionChange) int { return strings.Compare(a.Device, b.Device) })
	r.atStart = startChanges{changes: changes, acks: bundle.KeyAcks(pol)}
	if r.judgeStartChanges() == 0 {
		return
	}
	undo := ". If nobody planned this, undo the edit"
	if r.cfg.InventoryService == nil || len(byInventory) == 0 {
		undo += ": for 24 hours port49d takes the old keys back without asking"
	}
	r.sayf("keys: since the last run, %s another shared key or transport: %s. Their logins fail until the devices match. port49d "+
		"checks no limit at a start%s. If it is planned, change the devices. The alert port49_start_connection_changes ends once you "+
		"set inventory.allow_changes: %s in port49d.yaml and send SIGHUP\n", haveOf(len(changes)), bundle.ChangesText(changes), undo,
		bundle.ChangeID(changes))
}

// judgeStartChanges sets port49_start_connection_changes: the changes of this start that are still in force and that nobody has
// allowed since, or 0 once they are no more than the limit.
func (r *reloader) judgeStartChanges() int {
	var left []bundle.ConnectionChange
	if l := r.cfg.InventoryLimits; len(r.atStart.changes) > 0 && l.AllowChanges != bundle.ChangeID(r.atStart.changes) {
		pol := r.live.Load()
		for _, c := range r.atStart.changes {
			if bundle.HasConnection(pol, c.Device, c.To) {
				left = append(left, c)
			}
		}
		if left = bundle.Uncovered(bundle.KeyMoves(left, pol, r.atStart.acks)); len(left) <= l.MaxConnectionChanges {
			left = nil
		}
	}
	r.metrics.StartConnectionChanges.Set(float64(len(left)))
	return len(left)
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
