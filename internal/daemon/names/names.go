// Package names decides whether a decision record may carry the username a
// device sent. Somebody who types a password at the username prompt would
// otherwise put it in the log, so a name port49 does not know is left out
// (spec §5.7, "A username port49 does not know").
//
// It answers from memory and from what the request already read: it asks the
// store nothing, and it decides no login, only what is written about one.
package names

import (
	"container/list"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/username"
)

// MaxSeen is how many names are remembered. The one not seen for the longest
// time goes first.
const MaxSeen = 10_000

// builtIn are the local accounts every installation may have, and the names
// some devices send by themselves for an enable to a level (spec §7).
var builtIn = func() []string {
	out := []string{"admin", "root"}
	for level := range 16 {
		out = append(out, fmt.Sprintf("$enab%d$", level))
	}
	return out
}()

// Names knows which usernames are real. A nil Names hides nothing.
type Names struct {
	now func() time.Time
	// declared reports a username of the policy in force; nil is no policy.
	declared func(name string) bool
	set      atomic.Pointer[settings]

	mu   sync.Mutex
	seen map[string]*list.Element
	// order has the name seen last at its front.
	order *list.List
}

type settings struct {
	local map[string]bool
	until time.Time
}

// New is a Names with no local account but the built-in ones.
func New(now func() time.Time, declared func(name string) bool) *Names {
	n := &Names{now: now, declared: declared, seen: map[string]*list.Element{}, order: list.New()}
	n.Set(nil, time.Time{})
	return n
}

// Set puts decision_log's two keys in force: the local accounts, and until
// when a name port49 does not know is shown all the same.
func (n *Names) Set(local []string, until time.Time) {
	s := &settings{local: map[string]bool{}, until: until}
	for _, l := range slices.Concat(builtIn, local) {
		s.local[username.Canonical(l)] = true
	}
	n.set.Store(s)
}

// Shown reports whether unknown names are written now.
func (n *Names) Shown() bool { return n != nil && n.now().Before(n.set.Load().until) }

// Found is Judge for a name port49 or the device has vouched for: a token, a
// receipt or a session was found under it, or the device let it in. It is
// shown and remembered.
func (n *Names) Found(s *decision.Session) {
	if n == nil || s == nil || s.Username == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if e, ok := n.seen[s.Username]; ok {
		n.order.MoveToFront(e)
		return
	}
	n.seen[s.Username] = n.order.PushFront(s.Username)
	if n.order.Len() > MaxSeen {
		last := n.order.Back()
		n.order.Remove(last)
		delete(n.seen, last.Value.(string))
	}
}

// Judge takes the name out of s when port49 does not know it, and says so.
// s.Username is the name as LoggedUsername left it.
func (n *Names) Judge(s *decision.Session) {
	if n == nil || s == nil || s.Username == "" || n.known(s.Username) {
		return
	}
	s.UsernameUnknown = true
	if n.Shown() {
		return
	}
	s.Username, s.UsernameRedacted = "", true
}

// LetIn is for a record a device sends only about somebody it has let in: a
// session's start, or a command. The name is shown, and remembered unless the
// device checked no name: with none, line or enable it takes any, a password
// typed as one included. method is the record's authen_method.
func (n *Names) LetIn(s *decision.Session, method string) {
	switch method {
	case "none", "line", "enable":
		return
	}
	n.Found(s)
}

func (n *Names) known(name string) bool {
	if n.set.Load().local[name] || n.declared != nil && n.declared(name) {
		return true
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.seen[name]
	if ok {
		n.order.MoveToFront(e)
	}
	return ok
}
