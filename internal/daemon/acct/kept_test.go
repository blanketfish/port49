package acct

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/daemon/authen"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// Decision 72: Junos's three commands reach the accounting log in full, as
// Junos sends them (one cmd ending in <cr>), and a word in the place of the
// number is still hidden. The same words from another platform are hidden.
func TestAccountingKeepsThreeJunosCommands(t *testing.T) {
	srx := authen.Peer{NAS: "srx-01", NASAddr: "10.20.0.8", Platform: "juniper_junos"}
	for _, c := range []struct {
		peer   authen.Peer
		args   []string
		hidden bool
	}{
		{srx, []string{"cmd=set cli screen-length 0 <cr>"}, false},
		{srx, []string{"cmd=set cli screen-width 0 <cr>"}, false},
		{srx, []string{"cmd=show cli authorization <cr>"}, false},
		{srx, []string{"cmd=set cli screen-length 0"}, false},
		{srx, []string{"cmd=set cli MARKER <cr>"}, true},
		{srx, []string{"cmd=set cli prompt MARKER <cr>"}, true},
		{srx, []string{"cmd=set cli screen-length MARKER <cr>"}, true},
		{srx, []string{"cmd=set cli screen-length 0 MARKER <cr>"}, true},
		{srx, []string{"cmd=set  cli screen-length 0 <cr>"}, true},
		{srx, []string{"cmd=SET CLI SCREEN-LENGTH 0 <cr>"}, true},
		{srx, []string{"cmd=set cl screen-length 0 <cr>"}, true},
		{peer, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=screen-length", "cmd-arg=0", "cmd-arg=<cr>"}, true},
		{peer, []string{"cmd=show", "cmd-arg=cli", "cmd-arg=authorization", "cmd-arg=<cr>"}, true},
		{peer, []string{"cmd=set cli screen-length 0 <cr>"}, true},
	} {
		h, _, out, stop := setup(t)
		h.Handle(context.Background(), c.peer, acct(wire.AcctFlagStop, "alice", "0", append([]string{"task_id=2", "service=shell",
			"session_pid = 31050"}, c.args...)...))
		stop()
		var m map[string]any
		if err := json.Unmarshal([]byte(strings.Split(strings.TrimSpace(out.String()), "\n")[0]), &m); err != nil {
			t.Fatal(err)
		}
		rec := m["record"].(map[string]any)
		if got := rec["redacted"] == true; got != c.hidden || strings.Contains(out.String(), platform.Redacted) != c.hidden ||
			strings.Contains(out.String(), "MARKER") {
			t.Errorf("%s %v: hidden %v, want %v: %s", c.peer.Platform, c.args, got, c.hidden, out)
		}
	}
}
