package port49d

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/policy"
)

// This file is port49d's own limit on changes of a key, transport or address in one reload (spec §10, decisions 64 and 65). For the
// service's document it counts only where the service's own count can't be trusted.

// distrust is why port49d counts the changes of an inventory itself; the zero value is an inventory_file.
type distrust struct {
	service bool
	// wentBack is the sequence in force that the service's fell back to or below: it lost its state, or got an older one
	// back. 0 is none, and then the service counted under another policy.
	wentBack int64
	// unsplit is set where the service can be trusted, but the new policy doesn't load over the old inventory: nobody can tell
	// which changes are the policy's, and the service didn't count those.
	unsplit bool
	// first is set for the first inventory from the service after an inventory_file: the service had nothing to compare it with.
	first bool
}

// checkConnections refuses changes over l's limit, unless they are the list that l.ApproveChanges names; for that list it
// returns the line to say once it is in force.
func checkConnections(l config.InventoryLimits, changes []bundle.ConnectionChange, d distrust) (string, error) {
	if len(changes) <= l.MaxConnectionChanges {
		return "", nil
	}
	id := bundle.ChangeID(changes)
	if l.ApproveChanges == id {
		return fmt.Sprintf("inventory: inventory.approve_changes %s lets this change through: %s. These logins fail until the "+
			"devices match", id, bundle.ChangesText(changes)), nil
	}
	tooMany := bundle.TooManyConnectionChanges(changes, l.MaxConnectionChanges)
	if l.ApproveChanges != "" {
		// An ID that port49-inventory printed for a list that also removes devices is another one, and fits only `port49-inventory sync --approve`.
		tooMany += fmt.Sprintf(". inventory.approve_changes is %s, which is not this list's ID (%s). An ID from `port49-inventory sync "+
			"--dry-run` for a list that also removes devices is for `port49-inventory sync --approve ID`, not for this setting", l.ApproveChanges, id)
	}
	allow := fmt.Sprintf("set inventory.approve_changes: %s in port49d.yaml and send SIGHUP", id)
	const stuck = "nothing that you change in your source of truth reaches port49 now, so a stolen device that you remove there " +
		"stays in port49. Logins go on as before. The reason: "
	switch {
	case !d.service:
		return "", errors.New("nothing in this file applies now, so a stolen device that you remove from it stays in port49. " +
			"Logins go on as before. The reason: " + tooMany + ". If nobody planned this, undo the edit. If it is planned, check " +
			"the file with `port49 inventory diff`, then " + allow + ", and change the devices: their logins fail until they " +
			"match. " + startsUnchecked)
	case d.first:
		return "", errors.New(tooMany + ". If the new values are wrong, correct them in your source of truth or in the policy. If they are right, " +
			allow + ", and change the devices: their logins fail until they match")
	case d.wentBack > 0:
		return "", fmt.Errorf(stuck+"%s. The service's sequence went back to or below %d, which is in force here, so "+
			"port49-inventory lost its state or was restored from an older copy, and it may give devices a key or an address they no longer "+
			"have. On port49-inventory's host, run `port49-inventory sync --dry-run`. If that shows held changes, let them through with `port49-inventory "+
			"sync --approve` and the ID it prints. Only if it holds nothing, or you can't use the service, compare the list "+
			"with the devices. If the new values are right, %s. If they are old ones, that stops those logins", tooMany,
			d.wentBack, allow)
	}
	if d.unsplit {
		return "", errors.New(stuck + tooMany + ". The new policy came with it and doesn't load with the old inventory, so port49d can't " +
			"tell which of the two makes these changes, and counts them all. If nobody planned them, undo the edit of key_groups. If the new " +
			"values are right, " + allow + ". If they are wrong, that stops those logins")
	}
	return "", errors.New(stuck + tooMany + ". port49d and port49-inventory have different policies, so port49d checks this " +
		"itself. Give both the same policy. If you can't use the service and the new values are right, " + allow +
		". If they are old ones, that stops those logins")
}

// staleAfterRestore refuses doc if the service's sequence went back and doc has sources that the service could not read since,
// or holds a removal of a device that inForce, the list this process has, doesn't have as the list does: a restored service
// has forgotten what was approved, so it brings back a device that was taken out, and it may be a stolen one. An ordinary hold
// keeps the device's record as it is in force, so it is no reason to refuse. proc is port49d or port49-broker, which both
// follow this rule.
func staleAfterRestore(doc *inventory.Published, d distrust, inForce *policy.Policy, proc string) error {
	if d.wentBack == 0 {
		return nil
	}
	goes := "Logins go on with the inventory port49d has"
	if proc == "port49-broker" {
		goes = "Tokens go on with the inventory port49-broker has"
	}
	if len(doc.Doc.UnreadSources) > 0 {
		names := strings.Join(doc.Doc.UnreadSources, ", ")
		return fmt.Errorf("port49-inventory was restored from an older copy while %s can't be read, so a device that you removed since, "+
			"such as a stolen one, may be back in this inventory. %s, and changes from every "+
			"source wait, removals included. Get %s working again, then port49-inventory publishes a new inventory and this ends by itself",
			names, goes, names)
	}
	have := map[string][]byte{}
	for _, dev := range inForce.Inventory().Devices {
		have[dev.Name] = recordOf(dev)
	}
	listed := make(map[string]int, len(doc.Inv.Devices))
	for i, dev := range doc.Inv.Devices {
		listed[dev.Name] = i
	}
	var back []string
	for _, name := range doc.Doc.HeldRemovals {
		i, there := listed[name]
		if !there {
			continue
		}
		if rec, ok := have[name]; !ok || !bytes.Equal(rec, recordOf(doc.Inv.Devices[i])) {
			back = append(back, name)
		}
	}
	if len(back) > 0 {
		return fmt.Errorf("port49-inventory was restored from an older copy, and its inventory brings back %s that %s took out or "+
			"changed since: %s. Nothing else from your source of truth reaches %s until this is settled. %s. First check that "+
			"these devices should really go. On the port49-inventory host, run `port49-inventory sync --dry-run`. If the devices should go, "+
			"run `port49-inventory sync --approve ID --device NAME` with the ID that the dry run prints, for these devices only (%s). "+
			"If one should stay, put it back in your source of truth, and the next list ends this",
			countOf(len(back), "device"), proc, bundle.NameList(back), proc, goes, bundle.NameList(back))
	}
	return nil
}

// recordOf is the bytes of one device's record in the inventory, as the bundle's name is made of them.
func recordOf(dev admission.Device) []byte {
	return bundle.Canonical(admission.Inventory{Devices: []admission.Device{dev}})
}

// approvedFor is the removals doc names that port49d excuses from its own limit: those newer than the list in force. With an
// inventory_file in force nothing is excused, because nobody has counted what the service takes out first.
func (r *reloader) approvedFor(doc *inventory.Published) map[string]string {
	if doc == nil || r.onFile {
		return nil
	}
	return doc.Doc.ApprovedSince(r.inForceAt)
}

// sayApproved says once, when a list is in force, which devices it took out that a person had approved: the first thing to look at
// if a list took out many devices and nobody remembers approving them.
func (r *reloader) sayApproved(old, pol *policy.Policy, approved map[string]string, seq int64, now time.Time) {
	if names := bundle.ApprovedUsed(old, pol, approved, now); len(names) > 0 {
		r.sayf("inventory: bundle %d took out %s that a person approved: %s\n", seq, countOf(len(names), "device"),
			bundle.NameList(names))
	}
}

// keyChangesTaken is what a reload that passed connections changes, for tookConnections.
type keyChangesTaken struct {
	allowed string // checkConnections' line for an inventory let through
	// kept is the changes that can be undone without leave: the policy's, and an inventory_file's. moved is the policy's that
	// give a device another key, back those that give it the earlier one.
	kept, moved, back []bundle.ConnectionChange
	// fileBack is what an inventory_file gives back.
	fileBack []bundle.ConnectionChange
}

// connections judges the changes of keys and transports that pol makes to old. base is pol's policy over old's inventory for
// a reload of both sources, pol for one of the policy alone, and old for one of the inventory alone. doc is nil for an
// inventory_file.
func (r *reloader) connections(old, base, pol *policy.Policy, doc *inventory.Published) (keyChangesTaken, error) {
	if r.procName() == "port49-broker" {
		// It serves no device, but it sends the address with the token, and `port49 ssh` connects there. Nobody has counted the first
		// inventory after an inventory_file. The list is port49d's, so that one ID lets it through in both. After a restore of the
		// service it refuses what port49d refuses: a device that port49d took out, and addresses that the backup had.
		if doc == nil {
			return keyChangesTaken{}, nil
		}
		if !r.onFile {
			d := distrust{service: true, wentBack: r.wentBack}
			if err := staleAfterRestore(doc, d, old, r.procName()); err != nil {
				return keyChangesTaken{}, err
			}
			if d.wentBack == 0 {
				return keyChangesTaken{}, nil
			}
			// After a restore the list may give devices the backup's older addresses, and `port49 ssh` would send a token there.
			// The same function and limit as port49d's, so that one ID lets a list through in both.
			_, byInventory := bundle.SplitConnectionChanges(old, base, pol, r.now())
			allowed, err := checkConnections(r.cfg.InventoryLimits, byInventory, d)
			return keyChangesTaken{allowed: allowed}, err
		}
		_, byInventory := bundle.SplitConnectionChanges(old, base, pol, r.now())
		byInventory, _ = bundle.Stopping(byInventory)
		allowed, err := checkConnections(r.cfg.InventoryLimits, byInventory, distrust{service: true, first: true})
		return keyChangesTaken{allowed: allowed}, err
	}
	t, err := r.judgeConnections(old, base, pol, doc)
	if base == pol { // the policy alone moves no address
		return t, err
	}
	var claims []bundle.AddressClaim
	if err != nil {
		claims = bundle.AddressClaims(old.Inventory(), pol.Inventory())
	}
	// Tried with a new policy too, an inventory that passes here can still be refused for that policy, and then nothing has changed.
	if err != nil || base == old {
		r.claimed(len(claims))
	}
	if len(claims) > 0 {
		more := ""
		switch n := len(claims) - 1; {
		case n == 1:
			more = ". The same goes for 1 more address"
		case n > 1:
			more = fmt.Sprintf(". The same goes for %d more addresses", n)
		}
		if more != "" && doc == nil {
			more += ", and `port49 inventory diff` lists them all"
		}
		err = fmt.Errorf("%w. %s%s", err, claims[0].Line(), more)
	}
	return t, err
}

// claimed sets port49_inventory_held_addresses_claimed.
func (r *reloader) claimed(n int) {
	r.addressesClaimed = n
	r.metrics.HeldAddressesClaimed.Set(float64(n))
}

// stillClaimed is claimed for an inventory refused for something else than its changes: another fault in the file doesn't end the
// page, and an undone claim does.
func (r *reloader) stillClaimed(old *policy.Policy, inv admission.Inventory) {
	if r.addressesClaimed > 0 {
		r.claimed(len(bundle.AddressClaims(old.Inventory(), inv)))
	}
}

func (r *reloader) judgeConnections(old, base, pol *policy.Policy, doc *inventory.Published) (keyChangesTaken, error) {
	var t keyChangesTaken
	now := r.now()
	byPolicy, byInventory := bundle.SplitConnectionChanges(old, base, pol, now)
	var d distrust
	t.kept = byPolicy
	if doc == nil {
		t.kept = append(slices.Clone(byPolicy), byInventory...)
		t.fileBack, byInventory = r.keysBefore.WaysBack(byInventory, pol, now)
	} else if d = (distrust{service: true, wentBack: r.wentBack, first: r.onFile}); d.first {
		// Nobody has counted these.
	} else if d.wentBack == 0 && doc.Doc.PolicySHA256 == pol.Source {
		if d.unsplit = base == nil; !d.unsplit {
			byInventory = nil // the service counted
		}
	} else if err := staleAfterRestore(doc, d, old, r.procName()); err != nil {
		return t, err
	}
	if doc == nil || d.first { // the operator's own edit: a lost address or another first one only warns
		var others []bundle.ConnectionChange
		byInventory, others = bundle.Stopping(byInventory)
		r.noteKept(others)
	}
	t.back, t.moved = r.keysBefore.WaysBack(byPolicy, pol, now)
	moves := bundle.KeyMoves(t.moved, pol, old.Acknowledgments())
	over := bundle.Uncovered(moves)
	l := r.cfg.InventoryLimits
	limit := l.MaxConnectionChanges
	if both(over, byInventory) <= limit {
		return t, nil
	}
	if len(byInventory) > 0 && l.ApproveChanges == bundle.ChangeID(byInventory) {
		l.MaxConnectionChanges = 0 // for the line
		t.allowed, _ = checkConnections(l, byInventory, d)
		if byInventory = nil; len(over) <= limit {
			return t, nil
		}
	}
	switch what := changesOfPolicy(moves); {
	case len(byInventory) > limit:
		// The inventory's own refusal first: it knows a restored service, where leave would lock the devices out.
		_, err := checkConnections(l, byInventory, d)
		if len(over) > 0 {
			err = fmt.Errorf("%w. The new policy, which was tried with this inventory, also gives %s another TACACS+ key: %s", err,
				countOf(len(over), "device"), what)
		}
		if len(over) > limit {
			err = fmt.Errorf("%w. %s", err, remediesOf(moves))
		}
		return t, err
	case len(over) > limit:
		return t, r.policyMovesKeys(old, pol, moves, fmt.Sprintf("The new one gives %s another TACACS+ key, more than "+
			"inventory.max_connection_changes (%d): %s", countOf(len(over), "device"), limit, what), d)
	default:
		return t, r.policyMovesKeys(old, pol, moves, fmt.Sprintf("The new one and the new inventory together give %s another TACACS+ "+
			"key, transport or address, more than inventory.max_connection_changes (%d). The policy: %s. The inventory: %s",
			countOf(both(over, byInventory), "device"), limit, what, bundle.ChangesText(byInventory)), d)
	}
}

// noteKept says once which devices lose an address, or get another first one, and keep an address: their logins go on.
func (r *reloader) noteKept(others []bundle.ConnectionChange) {
	if len(others) == 0 {
		return
	}
	names := make([]string, 0, 3)
	for _, c := range others[:min(len(others), 3)] {
		names = append(names, c.Device)
	}
	more := ""
	if len(others) > len(names) {
		more = fmt.Sprintf(" and %d more", len(others)-len(names))
	}
	r.sayf("inventory: %s with a lost address or another first one: %s%s. Each keeps an address, so its logins go on; "+
		"`port49 ssh` connects to the first one\n", bundle.DeviceCount(len(others)), strings.Join(names, ", "), more)
}

// both is how many devices a and b change. One whose key the policy changes and whose address the inventory changes is in both.
func both(a, b []bundle.ConnectionChange) int {
	return len(bundle.JoinConnectionChanges(slices.Concat(a, b)))
}

func countOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// maxMovesSaid is how many pairs of keys the refusal of a policy names.
const maxMovesSaid = 3

// changesOfPolicy is the moves that no entry lets through, by pair of keys.
func changesOfPolicy(moves []bundle.KeyMove) string {
	return firstMoves(moves, "; ", bundle.KeyMove.Text, func(more int) string { return fmt.Sprintf("and %s of keys more", countOf(more, "pair")) })
}

// remediesOf is how each of them gets through.
func remediesOf(moves []bundle.KeyMove) string {
	return firstMoves(moves, ". ", bundle.KeyMove.Remedy, func(int) string { return "`port49 policy diff` prints the entries for the others" })
}

func firstMoves(moves []bundle.KeyMove, sep string, text func(bundle.KeyMove) string, others func(more int) string) string {
	var out []string
	more := 0
	for _, m := range moves {
		switch {
		case m.Covers():
		case len(out) == maxMovesSaid:
			more++
		default:
			out = append(out, text(m))
		}
	}
	if more > 0 {
		out = append(out, others(more))
	}
	return strings.Join(out, sep)
}

// policyMovesKeys refuses pol for moves; what says how many devices they are. d is how far the inventory tried with it is trusted.
func (r *reloader) policyMovesKeys(old, pol *policy.Policy, moves []bundle.KeyMove, what string, d distrust) error {
	quarantined := bundle.NewlyQuarantined(old, pol, r.now())
	access, except := "Access that this policy takes away ends anyway once port49-broker has loaded it, but for a session that is open on "+
		"Junos only at logout", ""
	if len(quarantined) > 0 {
		names := make([]string, len(quarantined))
		for i, q := range quarantined {
			names[i] = q.Device
		}
		except = fmt.Sprintf(". The new policy also quarantines %s (%s). Sessions that are open there keep their old rights: end "+
			"them with `port49 revoke --principal`", countOf(len(names), "device"), bundle.NameList(names))
		access += ". The devices that it quarantines are an exception"
	}
	if r.cfg.Broker != nil {
		access, except = "Access that this policy takes away waits too. If that is urgent, use `port49 revoke --principal`", ""
	}
	if d.wentBack > 0 {
		except += ". port49-inventory was restored from an older copy, so its inventory may give devices a key or an address they no longer have. Run " +
			"`port49-inventory sync --dry-run` there before you let anything through"
	}
	return bundle.Over("Logins go on with the previous policy. %s. Their logins would fail, so nothing of this policy applies here. %s. Other key changes, devices that it takes out of service, and "+
		"redaction wait. If nobody planned the new keys, undo the edit of key_groups. If this edit is itself an undo, add the entry named here. %s%s", what, access,
		remediesOf(moves), except)
}

// tookConnections remembers the keys that old gave the devices of t, now that pol is in force, and says what the policy changed.
func (r *reloader) tookConnections(t keyChangesTaken, old, pol *policy.Policy, now time.Time) {
	if r.procName() == "port49-broker" {
		if t.allowed != "" {
			r.sayf("%s\n", t.allowed)
		}
		return
	}
	r.keysBefore = r.keysBefore.After(t.kept, bundle.BeforeOf(old, r.cfg.InventoryService == nil), pol, now)
	if t.allowed != "" {
		r.sayf("%s\n", t.allowed)
	}
	if len(t.moved) > 0 {
		r.sayf("policy: %s: %s. Logins there fail until the devices have that key. If this was wrong, undo the edit: for 24 hours "+
			"port49d takes the old key back without asking\n", haveAnotherKey(len(t.moved)), bundle.ChangesText(t.moved))
	}
	r.tookBack(t.back, t.fileBack, pol, now)
	r.judgeUnconfirmed()
}

// tookBack says what the policy and the inventory_file give back, and raises port49_connection_changes_unconfirmed for more than
// the limit: if someone undid a planned change by mistake, the devices already have the other key.
func (r *reloader) tookBack(byPolicy, byFile []bundle.ConnectionChange, pol *policy.Policy, now time.Time) {
	open := bundle.JoinConnectionChanges(append(r.sayBack("policy", byPolicy, pol), r.sayBack("inventory", byFile, pol)...))
	if len(open) <= r.cfg.MaxConnectionChanges {
		return
	}
	for _, c := range r.undone.Left(pol) {
		if !slices.ContainsFunc(open, func(n bundle.ConnectionChange) bool { return n.Device == c.Device }) {
			open = append(open, c)
		}
	}
	sortByDevice(open)
	r.undone = bundle.UnconfirmedChanges{Changes: open, Acks: bundle.KeyAcks(pol), Until: now.Add(24 * time.Hour)}
	r.sayf("keys: if undoing this was right, set inventory.approve_changes: %s in port49d.yaml and send SIGHUP. That ends the alert "+
		"port49_connection_changes_unconfirmed, which ends by itself after 24 hours\n", bundle.ChangeID(open))
}

// sayBack says back, the changes by file, "policy" or "inventory", that give devices the connection from before. It returns those
// that don't repair what a start brought and nobody confirmed.
func (r *reloader) sayBack(file string, back []bundle.ConnectionChange, pol *policy.Policy) []bundle.ConnectionChange {
	if len(back) == 0 {
		return nil
	}
	line := fmt.Sprintf("%s: %s the TACACS+ key, transport or address from before again: %s", file, haveOf(len(back)), bundle.ChangesText(back))
	open := slices.DeleteFunc(slices.Clone(back), func(c bundle.ConnectionChange) bool {
		return slices.ContainsFunc(r.atStart.Changes, func(s bundle.ConnectionChange) bool {
			return s.Device == c.Device && (!c.MovesKey() || s.To == c.From) && (!c.MovesAddress() || s.ToAddress == c.FromAddress)
		})
	})
	if len(open) > 0 {
		line += ". If these devices already have the other one, their logins fail now. To go forward again, put the " + file +
			" file from before this one back. "
		if file == "policy" {
			forward := make([]bundle.ConnectionChange, len(open))
			for i, c := range open {
				forward[i] = bundle.ConnectionChange{Device: c.Device, From: c.To, To: c.From}
			}
			line += "If it has no acknowledge: entry for this, add " + firstMoves(bundle.KeyMoves(forward, pol, pol.Acknowledgments()), " and ",
				bundle.KeyMove.Entry, func(int) string { return "what `port49 policy diff` prints for the others" })
		} else {
			line += "port49d may ask for an ID again"
		}
	}
	r.sayf("%s\n", line)
	return open
}

func sortByDevice(changes []bundle.ConnectionChange) {
	slices.SortFunc(changes, func(a, b bundle.ConnectionChange) int { return strings.Compare(a.Device, b.Device) })
}

func haveOf(devices int) string {
	if devices == 1 {
		return "1 device has"
	}
	return fmt.Sprintf("%d devices have", devices)
}

func haveAnotherKey(devices int) string { return haveOf(devices) + " another TACACS+ key now" }

// connectionsAtStart judges the bundle that this start took against the one from before, old, as a reload would, and refuses
// nothing: it says the changes over the limit and raises port49_connection_changes_unconfirmed. Changes of an earlier start that still
// stand count with them, so another restart doesn't end the alert.
func (r *reloader) connectionsAtStart(old bundle.Baseline, now time.Time) {
	if r.procName() == "port49-broker" {
		return
	}
	pol := r.live.Load()
	byPolicy, byInventory := bundle.ChangesSince(old, r.lastPolicyOver(old, pol), pol, now)
	kept := append(slices.Clone(byPolicy), byInventory...)
	var fileBack []bundle.ConnectionChange
	if r.cfg.InventoryService != nil {
		kept = byPolicy
		if r.wentBack == 0 && r.docPolicy == pol.Source && !r.fileUncompared {
			byInventory = nil // the service counted
		}
	} else {
		byInventory, _ = bundle.Stopping(byInventory)
		fileBack, byInventory = old.KeysBefore.WaysBack(byInventory, pol, now)
	}
	back, moved := old.KeysBefore.WaysBack(byPolicy, pol, now)
	r.keysBefore = old.KeysBefore.After(kept, old.Before(r.cfg.InventoryService == nil), pol, now)
	changes := bundle.JoinConnectionChanges(append(bundle.Uncovered(bundle.KeyMoves(moved, pol, old.KeyAcks)), byInventory...))
	for _, c := range old.AtStart.Left(pol) {
		if !slices.ContainsFunc(changes, func(n bundle.ConnectionChange) bool { return n.Device == c.Device }) {
			changes = append(changes, c)
		}
	}
	sortByDevice(changes)
	r.atStart, r.undone = old.AtStart, old.Undone
	r.tookBack(back, fileBack, pol, now)
	r.atStart = bundle.UnconfirmedChanges{Changes: changes, Acks: bundle.KeyAcks(pol)}
	if r.judgeUnconfirmed(); len(r.atStart.Changes) == 0 {
		return
	}
	undo := ". If nobody planned this, undo the edit"
	if r.cfg.InventoryService == nil || len(byInventory) == 0 {
		undo += ": for 24 hours after it, port49d takes the old keys and addresses back without asking"
	}
	r.sayf("keys: at a start of port49d, %s another TACACS+ key, transport or address: %s. Their logins fail until the devices match. port49d "+
		"checks no limit at a start%s. If it is planned, change the devices. The alert port49_connection_changes_unconfirmed ends once you "+
		"set inventory.approve_changes: %s in port49d.yaml and send SIGHUP\n", gotOf(len(changes)), bundle.ChangesText(changes), undo,
		bundle.ChangeID(changes))
}

func gotOf(devices int) string { return countOf(devices, "device") + " got" }

// lastPolicyOver is the policy of the last run over pol's inventory, to tell what the policy changed. It is nil without a copy that
// belongs to old, or where it doesn't load.
func (r *reloader) lastPolicyOver(old bundle.Baseline, pol *policy.Policy) *policy.Policy {
	if r.lastPolicy == nil || old.Policy != engine.HashOf(r.lastPolicy) {
		return nil
	}
	last, err := parseBundle(r.cfg, r.lastPolicy, pol.Inventory())
	if err != nil {
		return nil
	}
	return last
}

// judgeUnconfirmed sets port49_connection_changes_unconfirmed: the changes of a start and the changes undone that are still in
// force and that nobody has allowed since. A list that is no more than the limit is settled for good. It reports whether one was.
func (r *reloader) judgeUnconfirmed() (settled bool) {
	l, pol, now, sum := r.cfg.InventoryLimits, r.live.Load(), r.now(), 0
	for _, u := range []*bundle.UnconfirmedChanges{&r.atStart, &r.undone} {
		if len(u.Changes) == 0 {
			continue
		}
		left := len(u.Left(pol))
		if left <= l.MaxConnectionChanges || l.ApproveChanges == bundle.ChangeID(u.Changes) || u.Over(now) {
			*u, settled = bundle.UnconfirmedChanges{}, true
			continue
		}
		sum += left
	}
	r.metrics.UnconfirmedConnectionChanges.Set(float64(sum))
	return settled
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
	err := staleAfterRestore(mirror, d, old, procOf(cfg))
	if err == nil && (procOf(cfg) != "port49-broker" || d.wentBack > 0) { // the broker counts only after a restore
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
	if r.dry {
		r.wentBack = seq // `port49d inventory compare` judges and writes nothing
		return
	}
	if seq == r.wentBack && !r.wentBackOwed {
		return
	}
	said := seq == r.wentBack
	r.wentBack = seq
	err := writeWentBack(r.cfg.InventoryService.StateDir, seq)
	r.wentBackOwed = err != nil
	switch {
	case err != nil && said:
		// Tried again, and said at the first try.
	case err != nil && seq == 0:
		r.sayf("inventory: state_dir %s: %s; %s goes on, and at its next start it checks the inventory itself until it "+
			"applies one\n", r.cfg.InventoryService.StateDir, oneLine(err), r.procName())
	case err != nil:
		r.sayf("inventory: state_dir %s: %s; %s can't save that port49-inventory's sequence went back. Mend state_dir now: "+
			"after its next start it could take devices back from that service that were taken out\n", r.cfg.InventoryService.StateDir, oneLine(err), r.procName())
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
