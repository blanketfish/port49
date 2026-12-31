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

// loginState is what the policy makes of one subject, or of a person who is several at once, on one device: whether they may log in
// there, what the login is held to, and a hash of the decision the device would be given.
type loginState struct {
	ok  bool
	sig string
	mfa policy.MFARequirement
}

// anyBundle is the bundle ID that every decision is hashed under. The ID of a policy and its inventory differs whenever the lists
// differ, and the decision the device gets does not.
const anyBundle = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// stateOf is the policy's resolution, as a mint asks it, as a loginState.
func stateOf(res policy.Resolution, err error) loginState {
	if err != nil {
		return loginState{}
	}
	res.Blob.Bundle = anyBundle
	_, hash, herr := engine.Encode(res.Blob)
	if herr != nil {
		hash = "unhashed"
	}
	sig := strings.Join([]string{hash, res.Level, res.Ceiling, strconv.Itoa(int(res.MaxPrivilege)),
		strconv.FormatBool(res.HasCeiling), res.TokenTTL.String(), res.SessionAge.String()}, "|")
	return loginState{ok: true, sig: sig, mfa: res.PerLoginMFA}
}

// deviceEffect is, for one device in both lists, what the policy says of its people before and after.
type deviceEffect struct {
	lost      []string // subjects that could log in, and could not after
	lostPairs []string // people who are in both of two subjects, who could log in, and could not after
	lostWork  []string // the same for workloads in two workload groups
	gained    []string // subjects that could not, and could after
	rules     []string // subjects that can, both times, under other rules
	// touch is what the logins are then held to, in words, when it differs for some subject.
	touch string
}

// effects is what effectsOf found.
type effects struct {
	by map[string]deviceEffect
	// asked is how many times the policy was asked; pairs is how many pairs of subjects a person could be both of, and pairsSkipped
	// is set when asking for them would take more than maxPairAsks questions.
	asked, pairs, kinds int
	pairsSkipped        bool
	// guarded is a pair of subjects (with the word for who is in both) that each have access, before and after, and are refused together both
	// times: a person who is in a third group too is not asked for, and may be let in or refused by the change.
	guarded []string
}

// maxPairAsks (a variable, so that a test can lower it) is the most questions that pairs of subjects are asked in one run: the pairs times the kinds of device that changed.
var maxPairAsks = 200_000

// asker asks one policy, and keeps each answer by what a decision depends on: the subjects, the device's class (platform and the
// scopes that select it), and whether it is quarantined or refused by admission. A device of the same class gets the same answer.
type asker struct {
	p      *policy.Policy
	side   string
	now    time.Time
	memo   map[string]loginState
	asked  *int
	nomemo bool // a test turns the memory off, and the answers must not change
}

// kind is what a decision for d depends on, in one string: its class, its quarantine and whether admission refuses it.
func (a *asker) kind(d admission.Device) string {
	_, quarantined := a.p.Quarantined(d.Name, a.now)
	adm, ok := a.p.Admitted(d.Name)
	return a.p.DeviceClass(d) + "\x00" + strconv.FormatBool(quarantined) + strconv.FormatBool(ok && adm.Refused == "")
}

func (a *asker) state(subjects []string, d admission.Device) loginState {
	_, quarantined := a.p.Quarantined(d.Name, a.now)
	adm, ok := a.p.Admitted(d.Name)
	key := a.side + "|" + strings.Join(subjects, "\x00") + "|" + a.p.DeviceClass(d) + "|" + strconv.FormatBool(quarantined) +
		strconv.FormatBool(ok && adm.Refused == "")
	if v, hit := a.memo[key]; hit && !a.nomemo {
		return v
	}
	*a.asked++
	var res policy.Resolution
	var err error
	if len(subjects) == 1 {
		res, err = a.p.ResolveSubject(subjects[0], d, a.now)
	} else {
		res, err = a.p.ResolveTogether(subjects, d, a.now)
	}
	v := stateOf(res, err)
	a.memo[key] = v
	return v
}

// pairsOf is each pair of subjects that one person, or one workload, could be both of: a group with another group or with a subject that
// names one, of the same trust domain.
func pairsOf(p *policy.Policy) [][]string {
	all := p.SubjectNames()
	var out [][]string
	for _, groups := range [][]string{p.GroupSubjects(), p.WorkloadGroupSubjects()} {
		for i, g := range groups {
			for _, s := range all {
				if s == g || p.SubjectDomain(s) != p.SubjectDomain(g) || (slices.Contains(groups, s) && slices.Index(groups, s) < i) {
					continue
				}
				out = append(out, []string{g, s})
			}
		}
	}
	return out
}

// effectsOf asks the policy, for each device named in names and kept in the new list, what each subject could do there before and
// after, and what a person who is two subjects at once could. It is the policy's own resolution, not a reading of its scopes. The
// answers are kept by device class, so a fleet of thousands in a few classes is a few hundred questions.
func effectsOf(old, next *policy.Policy, names []string, now time.Time) effects {
	return effectsWith(old, next, names, now, false)
}

func effectsWith(old, next *policy.Policy, names []string, now time.Time, nomemo bool) effects {
	was := map[string]admission.Device{}
	for _, d := range old.Devices() {
		was[d.Name] = d
	}
	later := map[string]admission.Device{}
	for _, d := range next.Devices() {
		later[d.Name] = d
	}
	res := effects{by: map[string]deviceEffect{}}
	before := &asker{p: old, side: "old", now: now, memo: map[string]loginState{}, asked: &res.asked, nomemo: nomemo}
	after := &asker{p: next, side: "new", now: now, memo: map[string]loginState{}, asked: &res.asked, nomemo: nomemo}
	// The policy is the same on both sides, so a device that stays of the same kind (class, quarantine, admission) gets the same decision
	// from every subject, and one question per kind of change is all that is needed: the first device of each is asked, and the others
	// have its answer.
	type change struct{ from, to string }
	rep := map[string]string{}
	first := map[change]string{}
	var asked []string
	kinds := map[string]bool{}
	for _, name := range names {
		o, ok1 := was[name]
		n, ok2 := later[name]
		if !ok1 || !ok2 {
			continue
		}
		c := change{before.kind(o), after.kind(n)}
		if c.from == c.to {
			continue
		}
		f, seen := first[c]
		if !seen {
			first[c], f = name, name
			asked = append(asked, name)
			kinds["o"+c.from], kinds["n"+c.to] = true, true
		}
		rep[name] = f
	}
	subjects := next.SubjectNames()
	pairs := pairsOf(next)
	res.pairs, res.kinds = len(pairs), len(kinds)
	if len(pairs)*len(kinds) > maxPairAsks {
		res.pairsSkipped, pairs = true, nil
	}
	done := map[string]deviceEffect{}
	for _, name := range asked {
		o, n := was[name], later[name]
		var e deviceEffect
		bs, as := map[string]loginState{}, map[string]loginState{}
		for _, s := range subjects {
			b, a := before.state([]string{s}, o), after.state([]string{s}, n)
			bs[s], as[s] = b, a
			e.add(s, b, a, "")
		}
		unchanged := func(s string) bool {
			return bs[s].ok == as[s].ok && bs[s].sig == as[s].sig && reflect.DeepEqual(bs[s].mfa, as[s].mfa)
		}
		for _, pr := range pairs {
			b, a := pairState(before, pr, o, bs), pairState(after, pr, n, as)
			// A lost login is always said. Other rights are said for a pair only where neither subject's own changed: else they are said already.
			domain := next.SubjectDomain(pr[0])
			if (b.ok && !a.ok) || (unchanged(pr[0]) && unchanged(pr[1])) {
				e.add(pr[0]+" and "+pr[1], b, a, domain)
			}
			if !b.ok && !a.ok && bs[pr[0]].ok && bs[pr[1]].ok && as[pr[0]].ok && as[pr[1]].ok && thirdSubject(next, pr, domain) {
				res.guarded = append(res.guarded, who(domain)+" who are in both "+pr[0]+" and "+pr[1])
			}
		}
		done[name] = e
	}
	for name, f := range rep {
		if e := done[f]; e.any() {
			res.by[name] = e
		}
	}
	return res
}

// pairState is what a person who is both subjects of pr is held to on d. Where only one of them has any access there, that is the one's
// own decision; only where both do is the policy asked for them together.
func pairState(a *asker, pr []string, d admission.Device, single map[string]loginState) loginState {
	x, y := single[pr[0]], single[pr[1]]
	switch {
	case x.ok && y.ok:
		return a.state(pr, d)
	case x.ok:
		return x
	case y.ok:
		return y
	}
	return loginState{}
}

// add puts what changed between a (before) and b (after) for who into e. A lost login is a person lost for a subject, or for a pair.
func (e *deviceEffect) add(label string, b, a loginState, domain string) {
	who := label
	switch {
	case b.ok && !a.ok:
		switch domain {
		case "":
			e.lost = append(e.lost, who)
		case policy.DomainWorkloads:
			e.lostWork = append(e.lostWork, who)
		default:
			e.lostPairs = append(e.lostPairs, who)
		}
	case !b.ok && a.ok:
		e.gained = append(e.gained, who)
	case b.ok && a.ok:
		if !reflect.DeepEqual(b.mfa, a.mfa) {
			e.touch = mfaWords(a.mfa)
		}
		if b.sig != a.sig {
			e.rules = append(e.rules, who)
		}
	}
}

func (e deviceEffect) any() bool {
	return len(e.lost)+len(e.lostPairs)+len(e.lostWork)+len(e.gained)+len(e.rules) > 0 || e.touch != ""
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

// who is the words for the ones in a pair: people, or workloads.
func who(domain string) string {
	if domain == policy.DomainWorkloads {
		return "workloads"
	}
	return "people"
}

// thirdSubject reports whether the policy has a subject of the domain besides the pair.
func thirdSubject(p *policy.Policy, pr []string, domain string) bool {
	for _, s := range p.SubjectNames() {
		if s != pr[0] && s != pr[1] && p.SubjectDomain(s) == domain {
			return true
		}
	}
	return false
}
