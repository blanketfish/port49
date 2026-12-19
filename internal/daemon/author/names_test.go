package author

import (
	"context"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/daemon/names"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// A session authorization under a name port49 does not know hides it; a
// command shows it, because the log has to say who typed the command.
func TestAnUnknownNameInAuthorization(t *testing.T) {
	cases := []struct {
		name           string
		user           string
		method         uint8
		args           []string
		shown, learned bool
	}{
		{"a session", "Summer2026!", wire.AuthenMethodLocal, []string{"service=shell", "cmd="}, false, false},
		{"a command", "Summer2026!", wire.AuthenMethodLocal, []string{"service=shell", "cmd=show"}, true, true},
		{"a command on IOS XE, which always says none", "Summer2026!", wire.AuthenMethodNone, []string{"service=shell", "cmd=show"}, true, false},
		{"a session port49 let in", "alice", wire.AuthenMethodNone, []string{"service=shell", "cmd="}, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _, log := setup(t)
			n := names.New(time.Now, nil)
			h.WithNames(n)
			r := req(c.user, "vty0", c.args...)
			r.AuthenMethod = c.method
			h.Handle(context.Background(), peer, r)
			s := lastRecord(t, log)["session"].(map[string]any)
			if c.shown && (s["username"] == nil || s["username_unknown"] != nil) ||
				!c.shown && (s["username"] != nil || s["username_redacted"] != true || s["username_unknown"] != true) {
				t.Errorf("shown %v wanted, got %v", c.shown, s)
			}
			next := decision.Session{Username: map[bool]string{true: "alice", false: "summer2026!"}[c.user == "alice"]}
			n.Judge(&next)
			if learned := next.Username != ""; learned != c.learned {
				t.Errorf("learned %v, want %v", learned, c.learned)
			}
		})
	}
}
