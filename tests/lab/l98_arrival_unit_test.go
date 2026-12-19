package lab

import (
	"strings"
	"testing"
)

// Break-glass over SSH may arrive at the user prompt on a switch with no `aaa authorization exec` line: the session must then
// type `enable` with the startup file's password and arrive at `#`, and the note says where it arrived and whether `enable`
// was needed.
func TestL98ArrivalFactSaysWhereTheSessionArrivedAndWhetherEnableWasNeeded(t *testing.T) {
	priv := l98ArrivalFact("#", "")
	if !strings.Contains(priv, "arrived at the privileged prompt") || !strings.Contains(priv, "`enable` was not needed") {
		t.Errorf("%s", priv)
	}
	user := l98ArrivalFact(">", "raised")
	if !strings.Contains(user, "arrived at the user prompt") || !strings.Contains(user, "`enable` was needed and raised it") {
		t.Errorf("%s", user)
	}
	for _, out := range []string{"refused", "timeout", "unknown", "command_refused"} {
		if f := l98ArrivalFact(">", out); !strings.Contains(f, "did not raise it ("+out+")") {
			t.Errorf("%s: %s", out, f)
		}
	}
}

// What the harness does with each arrival.
func TestL98ArrivalNeedsPrivilegedExec(t *testing.T) {
	for _, tc := range []struct {
		node, text string
		enable     bool // `enable` must be typed
		err        bool // the arrival is neither prompt
	}{
		{"leaf1", "leaf1#", false, false},
		{"leaf1", "Last login: x\r\nleaf1>", true, false},
		{"leaf1", "banner only", false, true},
		{"leaf1", "", false, true},
	} {
		enable, err := l98ArrivalAction(tc.node, tc.text)
		if enable != tc.enable || (err != nil) != tc.err {
			t.Errorf("%q: enable %v err %v, want %v %v", tc.text, enable, err, tc.enable, tc.err)
		}
	}
}
