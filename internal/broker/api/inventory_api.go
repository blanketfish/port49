package api

import (
	"fmt"
	"slices"
	"strings"
)

// The inventory endpoints (spec §5.1.6; decision 85): a person starts a sync, a dry run or an approval of what waits at port49-inventory,
// through the broker. Starting and asking need the right sync_inventory; an approval needs it and a touch bound to its request.
const (
	// InventorySyncPath is POST: a sync or, with dry_run, a dry run. No touch.
	InventorySyncPath = "/v1/inventory/sync"
	// InventoryRunsPath is GET InventoryRunsPath + run: how a run is going. No touch.
	InventoryRunsPath = "/v1/inventory/runs/"
	// InventoryWaitingPath is GET: the list that waits, or with ?id=ID a list kept. No touch.
	InventoryWaitingPath = "/v1/inventory/waiting"
	// InventoryApprovePath is POST: an approval, with a touch.
	InventoryApprovePath = "/v1/inventory/approve"

	// InventoryApproveOperation is what the touch is for.
	InventoryApproveOperation = "approve_inventory"
	// MaxInventoryBody bounds an approval's body: 300 names of 255 bytes fit, 4 KiB would not hold them.
	MaxInventoryBody = 1 << 20
	// MaxApprovedDevices bounds the names of one approval, as the service's list does.
	MaxApprovedDevices = 20000
	// MaxInventoryReply bounds the answer the broker passes on and the agent reads: a list that waits can be long.
	MaxInventoryReply = 8 << 20
)

// InventorySyncRequest is POST /v1/inventory/sync.
type InventorySyncRequest struct {
	DryRun bool `json:"dry_run,omitempty"`
}

// InventoryApproveRequest is POST /v1/inventory/approve: the list that the person looked at by its ID, how many devices it
// showed them for this approval, and their names, or none for the whole list. The touch covers all of it.
type InventoryApproveRequest struct {
	ID      string   `json:"id"`
	Count   int      `json:"count"`
	Devices []string `json:"devices,omitempty"`
}

// InventoryApproveTarget is what the touch is shown for: the list and the devices, as the person was told them. The broker and the agent
// make it with this one function, from the request, so that the agent can hold the broker's challenge to what it sent.
func InventoryApproveTarget(r InventoryApproveRequest) string {
	n := r.Count
	devices := func(n int) string {
		if n == 1 {
			return "1 device"
		}
		return fmt.Sprintf("%d devices", n)
	}
	if len(r.Devices) == 0 {
		return fmt.Sprintf("%s, all %s", r.ID, devices(n))
	}
	names := slices.Clone(r.Devices)
	more := ""
	if len(names) > 5 {
		more = fmt.Sprintf(" and %d more", len(names)-5)
		names = names[:5]
	}
	return fmt.Sprintf("%s, %s: %s%s", r.ID, devices(len(r.Devices)), strings.Join(names, ", "), more)
}
