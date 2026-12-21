package author

import (
	"context"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/daemon/authen"
	"github.com/blanketfish/port49/internal/platform"
)

// Decision 72: an authorization record keeps Junos's three commands in full
// and hides everything near them, and the same words on another platform.
func TestAuthorizationKeepsThreeJunosCommands(t *testing.T) {
	srx := authen.Peer{NAS: "srx-01", NASAddr: "10.20.0.8", Platform: "juniper_junos"}
	for _, c := range []struct {
		peer   authen.Peer
		args   []string
		hidden bool
	}{
		{srx, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=screen-length", "cmd-arg=0", "cmd-arg=<cr>"}, false},
		{srx, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=screen-width", "cmd-arg=132", "cmd-arg=<cr>"}, false},
		{srx, []string{"cmd=show", "cmd-arg=cli", "cmd-arg=authorization", "cmd-arg=<cr>"}, false},
		{srx, []string{"cmd=set cli screen-length 0 <cr>"}, false},
		{srx, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=MARKER", "cmd-arg=<cr>"}, true},
		{srx, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=prompt", "cmd-arg=MARKER", "cmd-arg=<cr>"}, true},
		{srx, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=screen-length", "cmd-arg=MARKER", "cmd-arg=<cr>"}, true},
		{srx, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=screen-length", "cmd-arg=0", "cmd-arg=MARKER", "cmd-arg=<cr>"}, true},
		{srx, []string{"cmd=set", "cmd-arg=CLI", "cmd-arg=screen-length", "cmd-arg=0", "cmd-arg=<cr>"}, true},
		{srx, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=screen-length 0", "cmd-arg= ", "cmd-arg=<cr>"}, true},
		{peer, []string{"cmd=set", "cmd-arg=cli", "cmd-arg=screen-length", "cmd-arg=0", "cmd-arg=<cr>"}, true},
		{peer, []string{"cmd=show", "cmd-arg=cli", "cmd-arg=authorization", "cmd-arg=<cr>"}, true},
	} {
		h, _, log := setup(t)
		h.Handle(context.Background(), c.peer, req("alice", "vty0", append([]string{"service=shell"}, c.args...)...))
		r := lastRecord(t, log)["request"].(map[string]any)
		if got := r["redacted"] == true; got != c.hidden || strings.Contains(log.String(), platform.Redacted) != c.hidden ||
			strings.Contains(log.String(), "MARKER") {
			t.Errorf("%s %v: hidden %v, want %v: %s", c.peer.Platform, c.args, got, c.hidden, log)
		}
	}
}
