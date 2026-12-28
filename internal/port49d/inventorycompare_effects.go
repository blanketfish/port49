package port49d

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/policy"
)

// loginState is what the policy makes of one subject on one device: whether the subject may log in there, what the login is
// held to, and a hash of the decision the device would be given.
type loginState struct {
	ok  bool
	sig string
	mfa policy.MFARequirement
}

// loginOf asks the policy as a mint asks it: the same resolution, quarantine and admission checks.
func loginOf(p *policy.Policy, subject string, d admission.Device, now time.Time) loginState {
	res, err := p.ResolveSubject(subject, d, now)
	if err != nil {
		return loginState{}
	}
	_, hash, herr := engine.Encode(res.Blob)
	if herr != nil {
		hash = "unhashed"
	}
	sig := strings.Join([]string{hash, res.Username, res.Level, res.Ceiling, strconv.Itoa(int(res.MaxPrivilege)),
		strconv.FormatBool(res.HasCeiling), res.TokenTTL.String()}, "|")
	return loginState{ok: true, sig: sig, mfa: res.PerLoginMFA}
}

// deviceEffect is, for one device in both lists, what the policy says of its people before and after.
type deviceEffect struct {
	lost   []string // subjects that could log in, and could not after
	gained []string // subjects that could not, and could after
	rules  []string // subjects that can, both times, under other rules
	// touch is what the logins are then held to, in words, when it differs for some subject.
	touch string
}

// effectsOf asks the policy, for each device named in names and kept in the new list, what each subject could do there before
// and after. It is the policy's own resolution, not a reading of its scopes, so a rule that depends on the person (two grants
// that together break a ceiling) shows too.
func effectsOf(old, next *policy.Policy, names []string, now time.Time) map[string]deviceEffect {
	was := map[string]admission.Device{}
	for _, d := range old.Devices() {
		was[d.Name] = d
	}
	later := map[string]admission.Device{}
	for _, d := range next.Devices() {
		later[d.Name] = d
	}
	subjects := next.SubjectNames()
	out := map[string]deviceEffect{}
	for _, name := range names {
		o, ok1 := was[name]
		n, ok2 := later[name]
		if !ok1 || !ok2 {
			continue
		}
		var e deviceEffect
		for _, s := range subjects {
			before, after := loginOf(old, s, o, now), loginOf(next, s, n, now)
			switch {
			case before.ok && !after.ok:
				e.lost = append(e.lost, s)
			case !before.ok && after.ok:
				e.gained = append(e.gained, s)
			case before.ok && after.ok:
				if !reflect.DeepEqual(before.mfa, after.mfa) {
					e.touch = mfaWords(after.mfa)
				}
				if before.sig != after.sig {
					e.rules = append(e.rules, s)
				}
			}
		}
		if len(e.lost)+len(e.gained)+len(e.rules) > 0 || e.touch != "" {
			out[name] = e
		}
	}
	return out
}

// mfaWords says what a login is held to, in the words of someone who logs in.
func mfaWords(r policy.MFARequirement) string {
	if !r.Required() {
		return "no second factor any more"
	}
	var parts []string
	if r.Accepts(policy.HardwareKeyTouch) {
		parts = append(parts, "a security key touch")
	}
	if r.Accepts(policy.IdPMFA) {
		parts = append(parts, "a second factor from the identity provider")
	}
	if len(parts) == 0 {
		return "a second factor"
	}
	return strings.Join(parts, " or ")
}

// namesOf is the keys of m, in order.
func namesOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
