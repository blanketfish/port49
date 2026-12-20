package port49d

import (
	"fmt"
	"io"
	"slices"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/names"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/username"
)

// knownNames is the usernames port49d may write to the decision log (spec
// §5.7), and the re-read of decision_log at SIGHUP.
type knownNames struct {
	*names.Names
	cfgPath string
	now     func() time.Time
	cur     config.DecisionLog
	out     io.Writer
}

func newKnownNames(cfg config.Config, cfgPath string, live *policy.Live, now func() time.Time) *knownNames {
	k := &knownNames{Names: names.New(now, declaredIn(live)), cfgPath: cfgPath, now: now, cur: cfg.DecisionLog, out: stderr}
	k.Set(k.cur.LocalUsernames, k.cur.ShowUnknownUntil)
	return k
}

// declaredIn reports whether the policy in force declares a username. The
// names are collected once per policy: a record must not cost a walk over
// every subject.
func declaredIn(live *policy.Live) func(string) bool {
	if live == nil {
		return nil
	}
	type of struct {
		pol   *policy.Policy
		names map[string]bool
	}
	var last atomic.Pointer[of]
	return func(name string) bool {
		pol := live.Load()
		if pol == nil {
			return false
		}
		c := last.Load()
		if c == nil || c.pol != pol {
			c = &of{pol, map[string]bool{}}
			for n := range pol.DeclaredUsernames() {
				c.names[username.Canonical(n)] = true
			}
			last.Store(c)
		}
		return c.names[name]
	}
}

// reread puts decision_log in force as the file has it now. A file that does
// not read keeps what is in force, and the end time with it.
func (k *knownNames) reread() {
	raw, err := config.ReadRegular(k.cfgPath, config.MaxConfigSize)
	var d config.DecisionLog
	if err == nil {
		d, err = config.DecisionLogOf(raw, k.now())
	}
	if err != nil {
		fmt.Fprintf(k.out, "port49d: SIGHUP: decision_log is not re-read, so its earlier settings still apply. Correct %s, "+
			"then send SIGHUP again: %s\n", k.cfgPath, oneLine(err))
		for _, w := range showsUnknownNames(k.cur, k.now()) {
			fmt.Fprintf(k.out, "port49d: %s\n", w)
		}
		return
	}
	was := k.cur
	k.cur = d
	k.Set(d.LocalUsernames, d.ShowUnknownUntil)
	if !slices.Equal(was.LocalUsernames, d.LocalUsernames) {
		fmt.Fprintf(k.out, "port49d: SIGHUP: decision_log.local_usernames now has %d name(s), %d before\n",
			len(d.LocalUsernames), len(was.LocalUsernames))
	}
	on := showsUnknownNames(d, k.now())
	for _, w := range on {
		fmt.Fprintf(k.out, "port49d: %s\n", w)
	}
	if len(on) == 0 && len(showsUnknownNames(was, k.now())) > 0 {
		fmt.Fprintln(k.out, "port49d: SIGHUP: usernames port49d does not know are left out of the decision log again")
	}
}

// showsUnknownNames is the warning while decision_log.show_unknown_usernames_until is on.
func showsUnknownNames(d config.DecisionLog, now time.Time) []string {
	if !now.Before(d.ShowUnknownUntil) {
		return nil
	}
	return []string{fmt.Sprintf("until %s a password that somebody types as their username is readable in the decision log, because "+
		"decision_log.show_unknown_usernames_until is set. To end this sooner, remove that key and send port49d SIGHUP",
		d.ShowUnknownUntil.UTC().Format(time.RFC3339))}
}
