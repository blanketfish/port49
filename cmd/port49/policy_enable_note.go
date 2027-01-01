package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// enableLimitNotes says, once per subject, that enable is on and no grant
// limits it on a device. It is a note and never changes the exit code.
func enableLimitNotes(stdout io.Writer, p *policy.Policy, now time.Time) {
	for _, g := range p.EnableWithoutLimit(now) {
		how := "with any password"
		if g.Enable == "token" {
			how = "with a second token"
		}
		fmt.Fprintf(stdout, "note: %s has enable: %s and no max_privilege on %s: %s, enable gives level 15 there. "+
			"To limit it, set max_privilege on a grant for that device.\n", g.Subject, g.Enable, g.Device, how)
	}
}

// roleAt is a rule's role for a diff line. Where the rule prints with a value
// hidden, two rules can print alike, so the line adds the rule's place in the
// role: `extra, permit 2`.
func roleAt(p *policy.Policy, out *redacting, verdict string, r *engine.Match) string {
	if !strings.Contains(out.quote(r.Rule), platform.Redacted) {
		return r.Role
	}
	if place := p.RulePlace(r.Role, verdict, r.Rule); place != "" {
		return r.Role + ", " + place
	}
	return r.Role
}
