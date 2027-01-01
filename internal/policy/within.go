package policy

import (
	"slices"
	"strconv"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/engine"
)

// Within reports whether a token minted for old, under ceiling and enable,
// gives nothing that is, the answer for d now, refuses. It is false wherever
// that can't be shown from the two answers.
func (p *Policy) Within(old engine.Blob, ceiling uint8, enable string, is Resolution, d admission.Device) bool {
	now := is.Blob
	if old.Platform != now.Platform || old.Normalize != now.Normalize || old.FailClosed != now.FailClosed ||
		ceiling > is.MaxPrivilege || enableRank[enable] > enableRank[is.Enable] ||
		old.Privilege != now.Privilege && (p.levelIndex(old.Privilege) < 0 || p.levelIndex(old.Privilege) > p.levelIndex(now.Privilege)) {
		return false
	}
	// More permits and fewer denies only ever permit more (engine.Command),
	// and a longer pipe list lets more stages through.
	has := func(rules []engine.Rule, r engine.Rule) bool {
		return slices.ContainsFunc(rules, func(o engine.Rule) bool { return o.Verdict == r.Verdict && o.Rule == r.Rule })
	}
	for _, r := range old.Rules {
		if r.Verdict == engine.Permit && !has(now.Rules, r) {
			return false
		}
	}
	for _, r := range now.Rules {
		if r.Verdict == engine.Deny && !has(old.Rules, r) {
			return false
		}
	}
	for _, s := range old.Pipe {
		if !slices.Contains(now.Pipe, s) {
			return false
		}
	}
	for name, patterns := range old.Classes {
		if cur, ok := now.Classes[name]; ok && !slices.Equal(patterns, cur) {
			return false
		}
	}
	// The reply is the same, or each value that differs provably goes down.
	if slices.Equal(old.Attributes, now.Attributes) {
		return true
	}
	dialect := p.dialect(d.Platform)
	from, _, _ := p.render(dialect, now.Privilege)
	to, _, _ := p.render(dialect, old.Privilege)
	was, sent := attributesByName(now.Attributes), attributesByName(old.Attributes)
	if len(was) != len(sent) {
		return false
	}
	for name, v := range sent {
		if strings.EqualFold(name, "priv-lvl") {
			if lvlOf(v) < 0 || lvlOf(was[name]) < lvlOf(v) {
				return false
			}
		} else if rose(was[name], v, from, to, dialect, dialect) {
			return false
		}
	}
	return true
}

// lvlOf is the number of a reply's one priv-lvl, -1 for anything else.
func lvlOf(v []string) int {
	if len(v) != 1 {
		return -1
	}
	n, err := strconv.Atoi(v[0][strings.IndexAny(v[0], "=*")+1:])
	if err != nil {
		return -1
	}
	return n
}
