package names

import (
	"fmt"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/decision"
)

func judge(n *Names, name string) decision.Session {
	s := decision.Session{Username: name}
	n.Judge(&s)
	return s
}

func hidden(s decision.Session) bool {
	return s.Username == "" && s.UsernameRedacted && s.UsernameUnknown
}

func shown(s decision.Session, name string) bool {
	return s.Username == name && !s.UsernameRedacted && !s.UsernameUnknown
}

func TestOnlyAKnownNameIsShown(t *testing.T) {
	n := New(time.Now, func(name string) bool { return name == "alice" })
	n.Set([]string{"BreakGlass"}, time.Time{})
	for _, name := range []string{"alice", "breakglass", "admin", "root", "$enab0$", "$enab15$"} {
		if s := judge(n, name); !shown(s, name) {
			t.Errorf("%s: %+v, want it shown", name, s)
		}
	}
	if s := judge(n, "summer2026!"); !hidden(s) {
		t.Errorf("%+v, want it hidden", s)
	}
	n.Found(&decision.Session{Username: "carol"})
	if s := judge(n, "carol"); !shown(s, "carol") {
		t.Errorf("a name found before: %+v, want it shown", s)
	}
	// A new list replaces the old one, and the built-in names stay.
	n.Set(nil, time.Time{})
	if s := judge(n, "breakglass"); !hidden(s) {
		t.Errorf("a name taken off the list: %+v, want it hidden", s)
	}
	if s := judge(n, "root"); !shown(s, "root") {
		t.Errorf("root: %+v, want it shown", s)
	}
}

// Nothing to judge: no name was sent, or it was a token and is out already.
func TestANameLeftOutBeforeIsNotCalledUnknown(t *testing.T) {
	n := New(time.Now, nil)
	s := decision.Session{UsernameRedacted: true}
	n.Judge(&s)
	if s.UsernameUnknown {
		t.Errorf("%+v", s)
	}
	n.Found(&s)
	if len(n.seen) != 0 {
		t.Error("an empty name was remembered")
	}
}

func TestANilNamesHidesNothing(t *testing.T) {
	var n *Names
	n.Found(&decision.Session{Username: "x"})
	if s := judge(n, "x"); !shown(s, "x") || n.Shown() {
		t.Errorf("%+v", s)
	}
}

func TestTheSwitchEndsByItself(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	n := New(func() time.Time { return now }, nil)
	n.Set(nil, now.Add(time.Hour))
	if s := judge(n, "summer2026!"); s.Username != "summer2026!" || !s.UsernameUnknown || s.UsernameRedacted || !n.Shown() {
		t.Errorf("switch on: %+v, want the name and username_unknown", s)
	}
	now = now.Add(time.Hour)
	if s := judge(n, "summer2026!"); !hidden(s) || n.Shown() {
		t.Errorf("switch over: %+v, want it hidden", s)
	}
}

// A person who logs in every day stays known while MaxSeen others come after.
func TestTheNameNotSeenForLongestGoesFirst(t *testing.T) {
	n := New(time.Now, nil)
	n.Found(&decision.Session{Username: "daily"})
	n.Found(&decision.Session{Username: "once"})
	for i := range MaxSeen - 1 {
		n.Found(&decision.Session{Username: fmt.Sprint("u", i)})
		if i == MaxSeen/2 {
			n.Found(&decision.Session{Username: "daily"})
		}
	}
	if len(n.seen) != MaxSeen || n.order.Len() != MaxSeen {
		t.Fatalf("%d and %d names remembered, want %d", len(n.seen), n.order.Len(), MaxSeen)
	}
	if s := judge(n, "daily"); !shown(s, "daily") {
		t.Error("the name seen again was forgotten")
	}
	if s := judge(n, "once"); !hidden(s) {
		t.Error("the name seen once, longest ago, is still known")
	}
}
