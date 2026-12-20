package platform

import (
	"fmt"
	"slices"
	"time"
)

// ceilingWarningOn names the platforms sent the session ceiling warning in
// a permit's server_msg (spec §5.6; decision 33): those spec §15 L34 found
// show it and still treat the reply as a permit, each entry citing its
// note. EOS, NX-OS and Junos showed nothing and stay off
// (tests/lab/results/L34-arista_eos.md, L34-cisco_nxos.md,
// L34-juniper_vsrx.md, L34-juniper_vjunos-router.md); their operators are
// warned by port49 token. An operator adds an unmeasured platform with
// session.ceiling_warning_platforms. A table in code, not in a platform
// set: a released set is never edited.
var ceilingWarningOn = map[string]bool{
	// Shown before the prompt at login and with show version's output, which
	// still ran (tests/lab/results/L34-cisco_iosxe.md).
	"cisco_iosxe": true,
}

// CeilingWarning reports whether name's permits carry the warning, given
// the platforms the operator added.
func CeilingWarning(name string, added []string) bool {
	return ceilingWarningOn[name] || slices.Contains(added, name)
}

// MaxCeilingWarning is the most session.ceiling_warning may be. The config
// refuses more, and the longest warning follows from it.
const MaxCeilingWarning = 24 * time.Hour

// SessionWarning is the warning a permit carries with left to go before the
// session ends. `port49 policy test` counts its length in a login reply.
func SessionWarning(left time.Duration) string {
	return fmt.Sprintf("port49: session ends in %dm - run 'port49 refresh'", CeilMinutes(left))
}

// CeilMinutes is d in whole minutes, rounded up, at least one: an operator
// told "0m" reads it as already over.
func CeilMinutes(d time.Duration) int {
	return max(1, int((d+time.Minute-1)/time.Minute))
}
