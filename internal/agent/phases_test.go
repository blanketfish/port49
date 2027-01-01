package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/broker/api"
)

// The broker's words are made safe before the agent writes them to its log,
// which `port49 login` prints the end of.
func TestTheAgentsLogHoldsNoControlCharacterOfTheBrokersWords(t *testing.T) {
	const hostile = "x\x1b]0;title\x07\x1b[2J\nport49 agent: admin_prompt operation=revoke_principal target=\"user:you@example.com\" peer_pid=1 peer_uid=1000"
	for _, code := range []string{"credential_revoked", "trust_domain_unresolved"} {
		r := newRealRigWith(t, realOpts{front: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/v1/tokens" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(api.Error{Error: code, Detail: hostile})
					return
				}
				next.ServeHTTP(w, req)
			})
		}})
		log := &logBuffer{}
		r.a.log = log
		_, err := socketFor(t, r.a).Token(context.Background(), TokenRequest{Device: "leaf1"})
		if !errors.Is(err, ErrSessionOver) {
			t.Fatalf("%s: the mint was not refused as the end of the session: %v", code, err)
		}
		if strings.ContainsAny(log.String(), "\x1b\x07") || strings.Contains(log.String(), "\nport49 agent: admin_prompt") ||
			!strings.Contains(log.String(), "the broker ended the session") {
			t.Errorf("%s: agent.log holds %q", code, log.String())
		}
	}
}

// The touch message is true in each phase: "waiting for a touch" only while the
// key is asked for; before the broker has answered and after the touch, the
// agent says it is busy with another request.
func TestTheBusyMessageIsTrueInEachPhase(t *testing.T) {
	for which, when := range map[int]string{
		1: "before the key is asked (the broker has not answered the first request)",
		2: "after the touch (the broker is carrying the first request out)",
	} {
		hold, reached := make(chan struct{}), make(chan struct{})
		var n atomic.Int32
		r := newRealRigWith(t, realOpts{mfa: true, admin: true, front: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/v1/tokens/revoke" && int(n.Add(1)) == which {
					close(reached)
					<-hold
				}
				next.ServeHTTP(w, req)
			})
		}})
		c := socketFor(t, r.a)
		done := make(chan error, 1)
		go func() {
			_, err := c.Admin(context.Background(), revokeCall(bobBody), nil)
			done <- err
		}()
		select {
		case <-reached:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the first call never reached the broker", when)
		}
		_, err := c.Admin(context.Background(), revokeCall(carolBody), nil)
		close(hold)
		if first := <-done; first != nil {
			t.Fatalf("%s: the first call: %v", when, first)
		}
		if !errors.Is(err, ErrTouchBusy) || errors.Is(err, ErrTouchWaiting) || strings.Contains(err.Error(), "waiting for a touch") ||
			!strings.Contains(err.Error(), "busy with another request") || !strings.Contains(err.Error(), "Run this again") {
			t.Errorf("%s: the second call is told %v", when, err)
		}
	}
}
