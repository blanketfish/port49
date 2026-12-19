package acct

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/daemon/names"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// A name port49 does not know may be a password typed at the wrong prompt. A
// device sends a START or a command only for somebody it let in, so those show
// the name; a stop proves nothing.
func TestAnUnknownNameInAccounting(t *testing.T) {
	const typed = "Summer2026!"
	cases := []struct {
		name     string
		platform string
		flags    uint8
		method   uint8
		args     []string
		shown    bool // on this record
		learned  bool // for the next refusal
	}{
		{"a START", "arista_eos", wire.AcctFlagStart, wire.AuthenMethodLocal, []string{"service=shell"}, true, true},
		{"a Junos START, which has a cmd", "juniper_junos", wire.AcctFlagStart, wire.AuthenMethodLocal, []string{"cmd=login"}, true, true},
		{"a stop", "cisco_nxos", wire.AcctFlagStop, wire.AuthenMethodLocal, []string{"service=shell"}, false, false},
		{"a Junos stop, which has a cmd", "juniper_junos", wire.AcctFlagStop, wire.AuthenMethodLocal, []string{"cmd=logout"}, false, false},
		{"an update with the START bit", "cisco_iosxe", wire.AcctFlagStart | wire.AcctFlagWatchdog, wire.AuthenMethodLocal, []string{"service=shell"}, false, false},
		{"a command", "arista_eos", wire.AcctFlagStop, wire.AuthenMethodLocal, []string{"cmd=show", "cmd-arg=clock"}, true, true},
		{"a command after a login with no check", "cisco_iosxe", wire.AcctFlagStop, wire.AuthenMethodNone, []string{"cmd=show"}, true, false},
		{"a command after a login with the line password", "cisco_iosxe", wire.AcctFlagStop, wire.AuthenMethodLine, []string{"cmd=show"}, true, false},
		{"a START after a login with the enable password", "cisco_iosxe", wire.AcctFlagStart, wire.AuthenMethodEnable, []string{"service=shell"}, true, false},
		{"NX-OS reporting a failed login", "cisco_nxos", wire.AcctFlagStop, wire.AuthenMethodLocal, []string{"cmd=PAM: Authentication failed from sshd"}, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _, out, stop := setup(t)
			n := names.New(time.Now, nil)
			h.WithNames(n)
			p := peer
			p.Platform = c.platform
			req := acct(c.flags, typed, "vty0", c.args...)
			req.AuthenMethod = c.method
			h.Handle(context.Background(), p, req)
			spooled, err := os.ReadFile(h.spool.path)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			stop()
			var rec struct{ Session decision.Session }
			if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &rec); err != nil {
				t.Fatal(err)
			}
			if s := rec.Session; c.shown && (s.Username != "summer2026!" || s.UsernameUnknown) ||
				!c.shown && (s.Username != "" || !s.UsernameRedacted || !s.UsernameUnknown) {
				t.Errorf("shown %v wanted, got %+v", c.shown, s)
			}
			if !c.shown && strings.Contains(strings.ToLower(string(spooled)+out.String()), "summer2026") {
				t.Error("the name is in the spool or the log")
			}
			next := decision.Session{Username: "summer2026!"}
			n.Judge(&next)
			if learned := next.Username != ""; learned != c.learned {
				t.Errorf("learned %v, want %v", learned, c.learned)
			}
		})
	}
}

// A session port49 found, and the device's own machinery, keep their names.
func TestAKnownNameInAStopIsShown(t *testing.T) {
	for _, c := range []struct{ platform, user string }{{"arista_eos", "alice"}, {"test_system_users", "root"}} {
		h, _, out, stop := setup(t)
		h.WithNames(names.New(time.Now, nil))
		p := peer
		p.Platform = c.platform
		h.Handle(context.Background(), p, acct(wire.AcctFlagStop, c.user, "vty0", "service=shell"))
		stop()
		if !strings.Contains(out.String(), `"username":"`+c.user+`"`) || strings.Contains(out.String(), "username_unknown") {
			t.Errorf("%s: %s", c.user, out.String())
		}
	}
}
