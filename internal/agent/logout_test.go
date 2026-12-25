package agent

import (
	"context"
	"errors"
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
