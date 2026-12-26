package agent

import (
	"context"
	"errors"
	"github.com/blanketfish/port49/internal/hwkey"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// `port49 logout` asks the agent to end the session it holds: the agent says so
// in its log (not that the broker ended it), its Done closes so the process
// exits, and a mint after it is refused as a finished session is.
func TestLogoutEndsTheSessionTheAgentHolds(t *testing.T) {
	r := newRealRig(t)
	var log logBuffer
	r.a.log = &log
	c := socketFor(t, r.a)
	if _, err := c.Logout(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.a.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the agent did not end its session")
	}
	logged := log.String()
	if !strings.Contains(logged, "signed out") || strings.Contains(logged, "the broker ended") {
		t.Fatalf("the agent's log says %q", logged)
	}
	if _, err := r.a.Mint(context.Background(), "leaf1", false, 0, ""); !errors.Is(err, ErrSessionOver) {
		t.Fatalf("a mint after logout: %v", err)
	}
	// A second logout, the session being over already, is no error.
	if _, err := c.Logout(context.Background()); err != nil {
		t.Fatalf("a second logout: %v", err)
	}
}

// Logout is a POST: a GET of it is no sign-out, so nothing a link or a stray request
// can do ends the session.
func TestOnlyAPostSignsOut(t *testing.T) {
	r := newRealRig(t)
	rec := httptest.NewRecorder()
	r.a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/logout", nil))
	if rec.Code == http.StatusOK {
		t.Fatalf("a GET answered %d", rec.Code)
	}
	select {
	case <-r.a.Done():
		t.Fatal("a GET ended the session")
	default:
	}
}

// A key held for a touch in another window answers nothing until the touch ends. /logout must not wait for it:
// it answers at once, with the broker and the key reference the agent already knows (re-review finding 22).
type heldKey struct {
	hwkey.Key
	release chan struct{}
}

func (k heldKey) State() hwkey.State { <-k.release; return hwkey.Present }
func (k heldKey) Probe() hwkey.State { <-k.release; return hwkey.Present }

func TestLogoutAnswersWithoutAskingTheKey(t *testing.T) {
	r := newRealRig(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	r.a.key = heldKey{release: release}
	r.a.keyRef = "pkcs11:token=lab;id=%01"
	c := socketFor(t, r.a)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	info, err := c.Logout(ctx)
	if err != nil {
		t.Fatalf("logout waited for the key: %v", err)
	}
	if info.Broker != r.a.broker || info.Broker == "" || info.KeyRef != "pkcs11:token=lab;id=%01" {
		t.Fatalf("answered %+v, want the agent's broker %q and its key reference", info, r.a.broker)
	}
}
