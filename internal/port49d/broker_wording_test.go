package port49d

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/config"
)

// Every refusal and line that the code shared by port49d and the broker says, in the broker's role: none names port49d.yaml, which the
// broker does not read, and none says "Logins go on", which are the broker's tokens.
func TestWhatTheBrokerSaysNamesItsOwnFileAndItsTokens(t *testing.T) {
	scenes := map[string]func(rig *serviceRig){
		"removals over the limit": func(rig *serviceRig) {
			rig.receiveAt(0, rig.docOf(t, 1, rig.at(0), groupedPolicy, leaves(8), nil, nil))
			rig.receiveAt(1, rig.docOf(t, 2, rig.at(1), groupedPolicy, leaves(5), nil, nil))
		},
		"older addresses after a restore": func(rig *serviceRig) {
			rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
			rig.receiveAt(1, rig.docOf(t, 42, rig.at(1), groupedPolicy, leavesAt(8, 5), nil, nil))
			rig.receiveAt(2, rig.docOf(t, 41, rig.at(2), groupedPolicy, leaves(8), nil, nil))
		},
		"a device brought back by a restore": func(rig *serviceRig) {
			rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
			rig.receiveAt(1, rig.docOf(t, 42, rig.at(1), groupedPolicy, leaves(7), gone(rig.at(1), "removed", "leaf8"), nil))
			rig.receiveAt(2, rig.docOf(t, 42, rig.at(2), groupedPolicy, leaves(8), nil, []string{"leaf8"}))
		},
		"unread sources after a restore": func(rig *serviceRig) {
			rig.receiveAt(0, rig.docOf(t, 41, rig.at(0), groupedPolicy, leaves(8), nil, nil))
			rig.receiveAt(1, rig.unread(t, rig.docOf(t, 41, rig.at(1), groupedPolicy, leaves(9), nil, nil)))
		},
	}
	for name, scene := range scenes {
		for _, role := range bothRoles {
			rig := newServiceRig(t, groupedPolicy)
			rig.asRole(role)
			scene(rig)
			out := rig.out.String()
			if out == "" || !strings.Contains(out, "refused") && !strings.Contains(out, "restored") {
				t.Fatalf("%s, %v: nothing was refused: %q", name, role, out)
			}
			if role != config.RoleBroker {
				continue
			}
			for _, bad := range []string{"port49d.yaml", "Logins go on", "logins go on", "port49d missed"} {
				if strings.Contains(out, bad) {
					t.Errorf("%s: the broker says %q:\n%s", name, bad, out)
				}
			}
			if name == "removals over the limit" && !strings.Contains(out, "port49-broker missed lists") {
				t.Errorf("the words that the page searches for are gone:\n%s", out)
			}
		}
	}
}
