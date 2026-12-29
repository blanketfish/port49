package port49d

import (
	"fmt"
	"io"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/policy"
)

// reportAdmins says whether pol names anyone who can end another person's access (spec §12; decision 86) and
// sets port49_policy_no_admin. It never refuses the policy: both daemons serve one with no admin. A line is
// said when the state changes to one of the two, not at each reload after it. check-config calls it with
// fresh metrics, so it says the line there too.
func reportAdmins(w io.Writer, proc string, pol *policy.Policy, m *metrics.Metrics) {
	if m == nil || pol == nil {
		return
	}
	state := pol.Admins()
	if m.SetPolicyAdmins(int(state), state == policy.NoAdmin) == int(state) {
		return
	}
	kind, msg := pol.AdminFinding()
	if kind != "" {
		fmt.Fprintf(w, "%s: policy: %s: %s\n", proc, kind, msg)
	}
}
