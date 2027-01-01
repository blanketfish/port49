package synccmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/termstyle"
)

func heldResult(id string) inventory.Result {
	return inventory.Result{HeldID: id, DryRun: true, Outcome: inventory.OutcomeUnchanged,
		Held: []inventory.HeldChange{bundle.ConnectionChange{Device: "leaf1", From: "key a", To: "key a",
			FromAddress: "10.0.0.11", ToAddress: "10.0.0.12"}}}
}

func printed(res inventory.Result) string {
	var out bytes.Buffer
	PrintResultAs(&out, res, false, "port49 inventory sync", termstyle.New(&out, func(string) string { return "" }))
	return out.String()
}

// The approve command is printed only for an ID in the form port49 makes: 16
// digits and letters a to f.
func TestTheApproveCommandIsPrintedOnlyForAnIDPort49Makes(t *testing.T) {
	const id = "0123456789abcdef"
	if got := printed(heldResult(id)); !strings.Contains(got, "port49 inventory sync --approve "+id+"\n") {
		t.Fatalf("no approve command for a good ID:\n%s", got)
	}
	for _, bad := range []string{"0123456789abcdef; echo anything-here", "0123456789abcdef\x1b[2J", "0123456789ABCDEF",
		"0123456789abcde", "0123456789abcdef0", "", "$(id)0123456789"} {
		got := printed(heldResult(bad))
		if strings.Contains(got, "--approve") || strings.Contains(got, "echo anything") || strings.ContainsAny(got, "\x1b") {
			t.Errorf("ID %q: an approve command or a control character was printed:\n%s", bad, got)
		}
		if !strings.Contains(got, "no ID that port49 can approve") || !strings.Contains(got, "tell whoever runs port49") {
			t.Errorf("ID %q: the plain message is missing:\n%s", bad, got)
		}
	}
}
