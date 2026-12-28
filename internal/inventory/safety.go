package inventory

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

// overBound is a refusal of one source, for more than its bound.
type overBound struct {
	source string
	error
}

// checkSafety refuses next (spec §10, "Bounded change per sync"): empty, or
// admitting none under the service's policy, whatever any bound says; or with
// a source that takes more than its bound of the devices it gave prev out of
// service — removed from the bundle, kept and newly refused admission, or
// kept with no address left (port49d admits by address; pre-flight I2), or kept with no scope that a grant uses selecting
// it any more, read at at under next's policy (decision 75).
// A source prev had and the configuration no longer names is held to def,
// since its devices are leaving. prev nil, the first sync the service
// remembers, is bounded by nothing else: each port49d bounds it again.
func checkSafety(prev *Published, prevPol, next *policy.Policy, present map[string]bool, limit int,
	policyFile string, at time.Time, approved []HeldRemoval) error {
	if err := refuseOutright(next, policyFile); err != nil {
		return err
	}
	if prev == nil {
		return nil
	}
	held := map[[2]string]HeldRemoval{}
	for _, h := range entries(entryInput{prev: prev, prevPol: prevPol, next: next, present: present, at: at}) {
		// Approved: let through, though it stays in the total. The entry was compared whole when it was approved; here the device, the
		// source and the first removal reason say it, which is what the signed list keeps.
		if h.FirstRemoval() != "" && !slices.ContainsFunc(approved, func(o HeldRemoval) bool {
			return o.Source == h.Source && o.Device == h.Device && o.FirstRemoval() == h.FirstRemoval()
		}) {
			held[[2]string{h.Source, h.Device}] = h
		}
	}
	names := make([]string, 0, len(prev.Doc.Sources))
	for name := range prev.Doc.Sources {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		was := prev.Doc.Sources[name]
		b := limit
		if len(was) == 0 || b >= 100 {
			continue
		}
		removed, refused, unaddressed, noAccess, first := 0, 0, 0, 0, ""
		for _, d := range was {
			h, ok := held[[2]string{name, d}]
			if !ok {
				continue
			}
			switch h.FirstRemoval() {
			case bundle.Removed:
				removed++
			case bundle.Refused:
				if refused++; first == "" {
					first = "; the first one refused: " + d + " " + h.WhyOf(bundle.Refused)
				}
			case bundle.NoAddress:
				unaddressed++
			case bundle.NoLogin:
				if noAccess++; first == "" {
					first = "; the first one nobody could log in to: " + d
				}
			}
		}
		if gone := removed + refused + unaddressed + noAccess; bundle.OverLimit(gone, len(was), b, false) {
			what := fmt.Sprintf("source %s removes %d of %d devices and refuses %d more", name, removed, len(was), refused)
			if unaddressed > 0 {
				// Pre-flight I2: port49d admits by address.
				what += fmt.Sprintf(" and leaves %d more with no address", unaddressed)
			}
			if noAccess > 0 {
				what += fmt.Sprintf(", and nobody could log in to %d more", noAccess)
			}
			return overBound{name, fmt.Errorf("%s (%d%%), more than its safety.max_removed_percent (%d%%). The service should have held "+
				"these devices for approval, so this is a fault in port49: report it, and until it is fixed raise safety.max_removed_percent "+
				"in port49-inventory.yaml and restart port49-inventory if the change is meant%s", what, gone*100/len(was), b, first)}
		}
	}
	return nil
}

// refuseOutright is the refusal of a list that no limit can let through: it names no device, or the service's policy admits none.
func refuseOutright(next *policy.Policy, policyFile string) error {
	n := len(next.Devices())
	if n == 0 {
		return errors.New("the sources name no device; an empty inventory admits nothing, so it is never published")
	}
	if refused := next.AdmissionRefusals(); len(refused) == n {
		if !slices.ContainsFunc(refused, func(r admission.Resolved) bool { return r.Refusal != admission.RefusedTransport }) {
			// The policy is not at fault, so it is not what to check.
			return fmt.Errorf("none of the %d device(s) has a usable transport, so nothing new is published: %s %s", n,
				refused[0].Device.Name, refused[0].Refused)
		}
		return fmt.Errorf("the service's policy admits none of the %d device(s) (%s: %s); check key_groups in "+
			"policy_file %s", n, refused[0].Device.Name, refused[0].Refused, policyFile)
	}
	return nil
}
