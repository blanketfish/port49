package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/printsafe"
)

// The inventory endpoints (spec §5.1.6, §2; decision 85): a person starts a sync or a dry run, asks about a run and reads the list that
// waits with the right sync_inventory and no touch, and approves it with the same right and a touch bound to the request, whose body holds
// the ID, the number of devices and their names. The order is the other admin calls' (adminRight, then validity, then what the service says
// about the list, then the touch, then the run), so a caller without the right never presses the key, and one that names a list that is
// gone, a device that is not on it or another number is told so before any touch is asked for.

// InventoryService is port49-inventory as the broker uses it. *inventory.Client is one.
type InventoryService interface {
	Start(ctx context.Context, req inventory.RunRequest) (inventory.RunState, error)
	State(ctx context.Context, run string) (inventory.RunState, error)
	Waiting(ctx context.Context, id string) (inventory.Waiting, error)
}

// inventoryTimeout bounds each call to the service. A variable for the tests.
var inventoryTimeout = 10 * time.Second

var (
	listIDShape = regexp.MustCompile(`^[0-9a-f]{16}$`)
	runShape    = listIDShape
)

// inventoryRecord is the decision record of a call, with the operation and what is known of the list. It names no proof and no token.
func (b *Broker) inventoryRecord(c caller, op string, req api.InventoryApproveRequest, run string) decision.Record {
	rec := decision.Record{TS: b.Now(), Event: decision.EventInventorySync, Principal: c.principal,
		InventorySync: &decision.InventorySync{Operation: op, Run: run}}
	if op == api.InventoryApproveOperation {
		rec.InventorySync.ListID, rec.InventorySync.Count = req.ID, req.Count
		rec.InventorySync.Devices = slices.Clone(req.Devices[:min(len(req.Devices), decision.MaxSyncDevices)])
	}
	return rec
}

// sentUnanswered is whether a failed start may have run: the request was sent and no answer came. A record with no run says so. A
// refusal, and a connection that was never made, ran nothing.
func sentUnanswered(err error) bool {
	if inventory.IsAnswer(err) {
		return false
	}
	for _, never := range []error{inventory.ErrNoConnection, inventory.ErrNotListed, inventory.ErrBusy, inventory.ErrUnknownChange,
		inventory.ErrNotOnList, inventory.ErrWrongCount, inventory.ErrTooManyToApprove, inventory.ErrNotFound, inventory.ErrNoRun} {
		if errors.Is(err, never) {
			return false
		}
	}
	return true
}

// inventoryHead is what every inventory call does first: name the caller, and check the right, which is fixed by the route, so that a
// caller without it learns nothing and leaves one record, whatever it sent.
func (b *Broker) inventoryHead(w http.ResponseWriter, r *http.Request, op string, req api.InventoryApproveRequest) (caller, bool) {
	c, ok := b.authenticate(w, r, decision.EventInventorySync, "asked nothing")
	if !ok {
		return caller{}, false
	}
	if !b.adminRight(w, r, c, b.inventoryRecord(c, op, req, ""), []string{policy.RightSyncInventory},
		"starting a sync or approving what waits") {
		return caller{}, false
	}
	return c, true
}

// inventoryReady answers 409 no_inventory_service where this broker has no service to ask. It is after the right and the validity, so that
// a rightless caller learns nothing about the install.
func (b *Broker) inventoryReady(w http.ResponseWriter, c caller) bool {
	if b.Inventory == nil {
		writeError(w, http.StatusConflict, "no_inventory_service", "this install has no inventory sync: port49 reads its devices from a file. "+
			"Edit the file, and put it in place")
		return false
	}
	if !bundle.NameOK(c.principal) {
		writeError(w, http.StatusBadRequest, "bad_request", "your sign-in name can't be sent to port49-inventory: it holds a space or a character that is not printable ASCII")
		return false
	}
	return true
}

// inventoryFailed answers a call to the service that did not succeed, in words for the person, and the service's own text goes to the log.
func (b *Broker) inventoryFailed(w http.ResponseWriter, what string, err error, id string) {
	var short string
	switch {
	case errors.Is(err, inventory.ErrNotListed):
		b.logf("broker: port49-inventory refused this broker's certificate (%s): its name is not under brokers", what)
		writeError(w, http.StatusConflict, "broker_not_listed", "port49-inventory doesn't take a sync from this broker. Add the name that port49-inventory's log shows "+
			"for this broker under brokers: in port49-inventory.yaml, then start port49-inventory again")
		return
	case errors.Is(err, inventory.ErrBusy):
		writeError(w, http.StatusServiceUnavailable, "busy", "port49-inventory is busy with other syncs. Try again in a minute")
		return
	case errors.Is(err, inventory.ErrUnknownChange):
		writeError(w, http.StatusConflict, "unknown_list", fmt.Sprintf("there is no list %s any more. A list is kept for a day after it "+
			"changed. See what waits now: port49 inventory sync --dry-run. No touch was asked for", id))
		return
	case errors.Is(err, inventory.ErrUnknownRun):
		writeError(w, http.StatusNotFound, "unknown_run", "port49-inventory has no run with this number. It restarted, or the run is over 32 runs ago. "+
			"What was published stays; an approval may not have been carried out. Run the command again")
		return
	case errors.Is(err, inventory.ErrNotFound):
		b.logf("broker: %s: port49-inventory has no such path: it is older than this broker", what)
		writeError(w, http.StatusConflict, "inventory_too_old", "port49-inventory is older than this broker and doesn't know this call. "+
			"Upgrade port49-inventory to the version of the broker, then run the command again")
		return
	case errors.Is(err, inventory.ErrNoRun):
		writeError(w, http.StatusServiceUnavailable, "inventory_stopping", "port49-inventory is stopping, so nothing was started. "+
			"Run the command again when it is back")
		return
	case inventory.IsAnswer(err):
		b.logf("broker: %s: port49-inventory answered: %s", what, printsafe.Line(err.Error(), 300))
		writeError(w, http.StatusServiceUnavailable, "inventory_refused", "port49-inventory answered with something this broker doesn't "+
			"take as a start, so it is not known to have started anything. Its log says what it did; if the broker and the service are not the same version, "+
			"upgrade the older one")
		return
	case what == "asking about a run":
		// The run began: a sync that the person asked for is, or was, running there.
		b.logf("broker: %s: %s", what, printsafe.Line(err.Error(), 300))
		writeError(w, http.StatusServiceUnavailable, "inventory_unanswered", "port49-inventory did not answer while you waited. What was "+
			"published stays; an approval may not have been carried out. Run the command again to see the result")
		return
	case errors.Is(err, inventory.ErrNoConnection):
		short = printsafe.Line(err.Error(), 300)
		b.logf("broker: %s: %s", what, short)
		writeError(w, http.StatusServiceUnavailable, "inventory_unreachable", "the broker can't reach port49-inventory ("+
			strings.TrimPrefix(short, "no connection to the inventory service: ")+"). No sync was asked for. Logins go on with the last "+
			"list. Root can do the same on the port49-inventory server: sudo port49-inventory sync")
		return
	case strings.HasPrefix(what, "reading the list"):
		b.logf("broker: %s: %s", what, printsafe.Line(err.Error(), 300))
		writeError(w, http.StatusServiceUnavailable, "inventory_unanswered", "port49-inventory did not answer. Nothing was approved, and no "+
			"touch was asked for. Run the command again")
		return
	}
	b.logf("broker: %s: port49-inventory did not answer well: %s", what, printsafe.Line(err.Error(), 300))
	writeError(w, http.StatusServiceUnavailable, "inventory_unanswered", "port49-inventory did not answer, and the sync may have started. "+
		"Run the command again to see the result; the port49-inventory log says what it did")
}

// writeInventory answers v as JSON, or 502 when the answer is over the agent's limit: a list of waiting devices can be that long.
func writeInventory(w http.ResponseWriter, code int, v any) {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > api.MaxInventoryReply {
		writeError(w, http.StatusBadGateway, "inventory_reply_too_large", "port49-inventory's answer is too long to pass on: look in port49-inventory's log "+
			"or run `port49-inventory sync --dry-run` on its server")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(raw, '\n'))
}

// inventorySync is POST /v1/inventory/sync (sync_inventory, no touch): a sync, or with dry_run a dry run.
func (b *Broker) inventorySync(w http.ResponseWriter, r *http.Request) {
	body, ok := readAdminBody(w, r, maxAdminBody)
	if !ok {
		return
	}
	var req api.InventorySyncRequest
	decodeFailed := decodeAdminBody(body, &req) != nil
	op := "sync"
	if !decodeFailed && req.DryRun {
		op = "dry_run"
	}
	c, ok := b.inventoryHead(w, r, op, api.InventoryApproveRequest{})
	if !ok {
		return
	}
	if decodeFailed {
		writeError(w, http.StatusBadRequest, "bad_request", `the body is {"dry_run": true}, or {}`)
		return
	}
	if !b.inventoryReady(w, c) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), inventoryTimeout)
	defer cancel()
	st, err := b.Inventory.Start(ctx, inventory.RunRequest{Person: c.principal, DryRun: req.DryRun})
	if err != nil {
		if sentUnanswered(err) {
			b.emit(b.inventoryRecord(c, op, api.InventoryApproveRequest{}, ""))
		}
		b.inventoryFailed(w, "starting a "+op, err, "")
		return
	}
	b.emit(b.inventoryRecord(c, op, api.InventoryApproveRequest{}, st.Run))
	writeInventory(w, http.StatusAccepted, st)
}

// inventoryRun is GET /v1/inventory/runs/{run}. A question writes no record.
func (b *Broker) inventoryRun(w http.ResponseWriter, r *http.Request) {
	c, ok := b.inventoryHead(w, r, "status", api.InventoryApproveRequest{})
	if !ok {
		return
	}
	run := r.PathValue("run")
	if !runShape.MatchString(run) {
		writeError(w, http.StatusBadRequest, "bad_request", "a run's number is 16 digits and letters a to f")
		return
	}
	if !b.inventoryReady(w, c) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), inventoryTimeout)
	defer cancel()
	st, err := b.Inventory.State(ctx, run)
	if err != nil {
		b.inventoryFailed(w, "asking about a run", err, "")
		return
	}
	writeInventory(w, http.StatusOK, st)
}

// inventoryWaiting is GET /v1/inventory/waiting, with ?id=ID for a list that was kept.
func (b *Broker) inventoryWaiting(w http.ResponseWriter, r *http.Request) {
	c, ok := b.inventoryHead(w, r, "status", api.InventoryApproveRequest{})
	if !ok {
		return
	}
	q := r.URL.Query()
	id := q.Get("id")
	if _, has := q["id"]; len(q) > 1 || has && (len(q["id"]) != 1 || !listIDShape.MatchString(id)) {
		writeError(w, http.StatusBadRequest, "bad_request", "the only query is id=, with a list's 16 digits and letters a to f")
		return
	}
	if !b.inventoryReady(w, c) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), inventoryTimeout)
	defer cancel()
	wt, err := b.Inventory.Waiting(ctx, id)
	if err != nil {
		b.inventoryFailed(w, "reading the list that waits", err, id)
		return
	}
	writeInventory(w, http.StatusOK, wt)
}

// approveInvalid is what is wrong with an approval's body alone, or "".
func approveInvalid(req api.InventoryApproveRequest) string {
	switch {
	case !listIDShape.MatchString(req.ID):
		return "the body names a list by its ID, 16 digits and letters a to f"
	case req.Count < 1:
		return "count is how many devices the list showed you for this approval, 1 or more"
	case len(req.Devices) > api.MaxApprovedDevices:
		return fmt.Sprintf("an approval names at most %d devices; approve the rest in another call", api.MaxApprovedDevices)
	case len(req.Devices) > 0 && req.Count != len(req.Devices):
		return "count is the number of devices named"
	}
	seen := map[string]bool{}
	for _, d := range req.Devices {
		if !bundle.DeviceNameOK(d) {
			return "a device's name is printable ASCII with no space"
		}
		if seen[d] {
			return "a device is named once"
		}
		seen[d] = true
	}
	return ""
}

// inventoryApprove is POST /v1/inventory/approve (sync_inventory and a touch). The right is checked first, then the body, then the
// list at the service (its ID, the devices and the count), and only then a touch is asked for, which covers the method, the path and the
// whole body, so that one touch can't approve another list, another number or other devices. The check before the touch runs again
// on the request that carries the proof.
func (b *Broker) inventoryApprove(w http.ResponseWriter, r *http.Request) {
	body, ok := readAdminBody(w, r, api.MaxInventoryBody)
	if !ok {
		return
	}
	var req api.InventoryApproveRequest
	bad := "the body is the list's ID, the count of devices and their names"
	if decodeAdminBody(body, &req) == nil {
		bad = approveInvalid(req)
	} else {
		req = api.InventoryApproveRequest{}
	}
	c, ok := b.inventoryHead(w, r, api.InventoryApproveOperation, req)
	if !ok {
		return
	}
	if bad != "" {
		writeError(w, http.StatusBadRequest, "bad_request", bad)
		return
	}
	if !b.inventoryReady(w, c) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), inventoryTimeout)
	defer cancel()
	wt, err := b.Inventory.Waiting(ctx, req.ID)
	if err != nil && !errors.Is(err, inventory.ErrUnknownChange) {
		b.inventoryFailed(w, "reading the list to approve", err, req.ID)
		return
	}
	if err != nil {
		wt = inventory.Waiting{}
	}
	approval := inventory.Approval{ID: req.ID, Count: req.Count, Devices: req.Devices}
	switch err := inventory.CheckApprovalOn(wt, approval); {
	case errors.Is(err, inventory.ErrUnknownChange):
		b.inventoryFailed(w, "approving", err, req.ID)
		return
	case errors.Is(err, inventory.ErrNotOnList):
		on := wt.Devices()
		off := req.Devices[slices.IndexFunc(req.Devices, func(d string) bool { return !slices.Contains(on, d) })]
		writeError(w, http.StatusConflict, "not_on_list", fmt.Sprintf("%s is not on list %s. No touch was asked for", printsafe.Line(off, 80), req.ID))
		return
	case errors.Is(err, inventory.ErrWrongCount):
		writeError(w, http.StatusConflict, "wrong_count", fmt.Sprintf("list %s has changed since it was shown to you. See what waits now: "+
			"port49 inventory sync --dry-run. No touch was asked for", req.ID))
		return
	case errors.Is(err, inventory.ErrTooManyToApprove):
		writeError(w, http.StatusConflict, "too_many_devices", fmt.Sprintf("list %s has more devices than one approval may name. Name some "+
			"of them with --device, and approve the rest in another call. No touch was asked for", req.ID))
		return
	case err != nil:
		b.inventoryFailed(w, "approving", err, req.ID)
		return
	}
	if !b.adminGate(w, r, c, body, api.InventoryApproveOperation, api.InventoryApproveTarget(req)) {
		return
	}
	// The names of what is approved are the list's when the request names none: the list is forgotten after a day, the record is not.
	named := req
	if len(named.Devices) == 0 {
		named.Devices = wt.Devices()
	}
	st, err := b.Inventory.Start(ctx, inventory.RunRequest{Person: c.principal, Approve: &approval})
	if err != nil {
		if sentUnanswered(err) {
			b.emit(b.inventoryRecord(c, api.InventoryApproveOperation, named, ""))
		}
		b.approvalFailed(w, err, req.ID)
		return
	}
	b.emit(b.inventoryRecord(c, api.InventoryApproveOperation, named, st.Run))
	writeInventory(w, http.StatusAccepted, st)
}

// approvalFailed answers an approval that the service refused after the touch: the list changed in the time between, or was never as
// shown. Nothing was approved, and the touch was spent, which the words say.
func (b *Broker) approvalFailed(w http.ResponseWriter, err error, id string) {
	const next = "See what waits now: port49 inventory sync --dry-run"
	switch {
	case errors.Is(err, inventory.ErrUnknownChange):
		writeError(w, http.StatusConflict, "unknown_list", fmt.Sprintf("there is no list %s any more, so nothing was approved. %s", id, next))
	case errors.Is(err, inventory.ErrWrongCount), errors.Is(err, inventory.ErrNotOnList), errors.Is(err, inventory.ErrTooManyToApprove):
		writeError(w, http.StatusConflict, "wrong_count", fmt.Sprintf("list %s has changed since it was shown to you, so nothing was approved. %s", id, next))
	default:
		b.inventoryFailed(w, "approving", err, id)
	}
}
