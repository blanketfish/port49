package synccmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/termstyle"
)

// A device that an approval changed is named once, with a reason or without one.
func TestAnApprovedDeviceIsNamedOnce(t *testing.T) {
	var out bytes.Buffer
	printApproved(&out, inventory.Result{ApprovedRemovals: []inventory.HeldRemoval{
		{Device: "leaf-01", Change: "address"},
		{Device: "leaf-02"},
	}}, termstyle.Style{})
	for _, name := range []string{"leaf-01", "leaf-02"} {
		if n := strings.Count(out.String(), name); n != 1 {
			t.Errorf("%s is named %d times, want once:\n%s", name, n, out.String())
		}
	}
}
