package agent

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/printsafe"
)

// The inventory calls (decision 85): a sync, a run's state and the list that waits take no touch; an approval takes one, and its challenge must
// be for the list, the count and the devices of the body that was sent. The agent derives the operation and the target from that body, with
// the function the broker uses, and builds the prompt from it, never from the broker's words.

var hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)

// classifyInventory is classifyAdmin for the inventory routes: ok says that req is one of them, and then call and err are the answer.
func classifyInventory(req AdminRequest) (call adminCall, ok bool, err error) {
	switch {
	case req.Path == api.InventorySyncPath:
		if req.Method != http.MethodPost {
			return adminCall{}, true, adminRefused("%s %s is not an admin call the agent makes", printsafe.Line(req.Method, 20), api.InventorySyncPath)
		}
		var r api.InventorySyncRequest
		if len(req.Body) > adminBodyMax {
			return adminCall{}, true, adminRefused("the body is over %d bytes", adminBodyMax)
		}
		if err := decodeStrict(req.Body, &r); err != nil {
			return adminCall{}, true, adminRefused("not a sync: the body is {\"dry_run\": true}, or {}")
		}
		return adminCall{}, true, nil
	case strings.HasPrefix(req.Path, api.InventoryRunsPath):
		if req.Method != http.MethodGet || len(req.Body) != 0 || !hex16.MatchString(strings.TrimPrefix(req.Path, api.InventoryRunsPath)) {
			return adminCall{}, true, adminRefused("a run is asked about with GET and its number, 16 digits and letters a to f")
		}
		return adminCall{}, true, nil
	case req.Path == api.InventoryWaitingPath || strings.HasPrefix(req.Path, api.InventoryWaitingPath+"?"):
		if req.Method != http.MethodGet || len(req.Body) != 0 {
			return adminCall{}, true, adminRefused("the list that waits is read with GET and no body")
		}
		if q, found := strings.CutPrefix(req.Path, api.InventoryWaitingPath+"?"); found {
			v, err := url.ParseQuery(q)
			if err != nil || len(v) != 1 || len(v["id"]) != 1 || !hex16.MatchString(v["id"][0]) || q != "id="+v["id"][0] {
				return adminCall{}, true, adminRefused("the only query of the list that waits is id=, with a list's 16 digits and letters a to f")
			}
		}
		return adminCall{}, true, nil
	case req.Path == api.InventoryApprovePath:
		if req.Method != http.MethodPost {
			return adminCall{}, true, adminRefused("%s %s is not an admin call the agent makes", printsafe.Line(req.Method, 20), api.InventoryApprovePath)
		}
		call, err := classifyApprove(req.Body)
		return call, true, err
	}
	return adminCall{}, false, nil
}

// classifyApprove is an approval's body as a call: strict, with a count that is the devices the person is told, so that the touch is
// for what the prompt says.
func classifyApprove(body []byte) (adminCall, error) {
	if len(body) > api.MaxInventoryBody {
		return adminCall{}, adminRefused("the body is over %d bytes", api.MaxInventoryBody)
	}
	var r api.InventoryApproveRequest
	if err := decodeStrict(body, &r); err != nil {
		return adminCall{}, adminRefused("not an approval: the body is the list's ID, the count of devices and their names")
	}
	switch {
	case !hex16.MatchString(r.ID):
		return adminCall{}, adminRefused("an approval names a list by its ID, 16 digits and letters a to f")
	case r.Count < 1:
		return adminCall{}, adminRefused("an approval's count is how many devices it shows you, 1 or more")
	case len(r.Devices) > api.MaxApprovedDevices:
		return adminCall{}, adminRefused("an approval names at most %d devices", api.MaxApprovedDevices)
	case len(r.Devices) > 0 && r.Count != len(r.Devices):
		return adminCall{}, adminRefused("an approval's count is the number of devices it names")
	}
	seen := map[string]bool{}
	for _, d := range r.Devices {
		if !bundle.DeviceNameOK(d) || seen[d] {
			return adminCall{}, adminRefused("an approval names each device once, in printable ASCII with no space")
		}
		seen[d] = true
	}
	return adminCall{op: api.InventoryApproveOperation, target: api.InventoryApproveTarget(r)}, nil
}

// approvePromptOf is the prompt of the approval that body is, which classifyApprove has accepted.
func approvePromptOf(body []byte) string {
	var r api.InventoryApproveRequest
	_ = decodeStrict(body, &r)
	return approvePrompt(r)
}

// approvePrompt is the line a person reads before they touch: what is approved and which list, in words and not the operation's name.
func approvePrompt(r api.InventoryApproveRequest) string {
	what := fmt.Sprintf("%d devices", r.Count)
	if r.Count == 1 {
		what = "1 device"
	}
	if len(r.Devices) > 0 {
		names := slices.Clone(r.Devices)
		more := ""
		if len(names) > 5 {
			more = fmt.Sprintf(" and %d more", len(names)-5)
			names = names[:5]
		}
		what += ": " + strings.Join(names, ", ") + more
	}
	return fmt.Sprintf("Touch your YubiKey to approve %s (list %s)", printsafe.Line(what, 600), r.ID)
}
