package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
)

// fakeClock is a clock whose sleeps advance it and take no time; slept is
// every wait asked for, in order.
type fakeClock struct {
	at    time.Time
	slept []time.Duration
}

func (f *fakeClock) clock() retryClock {
	return retryClock{
		now:   func() time.Time { return f.at },
		sleep: func(d time.Duration) { f.slept = append(f.slept, d); f.at = f.at.Add(d) },
	}
}

func storeDown(after time.Duration) error {
	return &agent.StoreUnavailableError{
		Err:        &agent.BrokerUnavailableError{Err: errors.New("agent: the broker is unavailable just now (store_unavailable): d; retry in 5s")},
		RetryAfter: after,
	}
}

// `port49 token` retries a mint refused store_unavailable, waiting the
// reply's Retry-After (2s, 4s, 8s when it has none) between tries, and gives the
// token once the broker is ready (spec §5.7; issue #11). Without a Retry-After the waits are 2s, 4s, then 8s.
func TestTokenRetriesStoreUnavailableThenSucceeds(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	var errb strings.Builder
	item, err := mintRetrying(func() (api.MintItem, error) {
		calls++
		switch calls {
		case 1:
			return api.MintItem{}, storeDown(7 * time.Second)
		case 2:
			return api.MintItem{}, storeDown(0)
		}
		return permit, nil
	}, fc.clock(), "port49 token", &errb)
	if err != nil || item.Login != "LOGINTOKEN" || calls != 3 {
		t.Fatalf("item %+v err %v after %d calls", item, err, calls)
	}
	if len(fc.slept) != 2 || fc.slept[0] != 7*time.Second || fc.slept[1] != 4*time.Second {
		t.Fatalf("waited %v, want the Retry-After (7s) and then the second of the defaults (4s)", fc.slept)
	}
	if strings.Contains(errb.String(), "LOGINTOKEN") {
		t.Fatalf("stderr holds the token: %q", errb.String())
	}
}

// A broker that stays unavailable is waited on for 30s in all, then the last
// error stands as it always did.
func TestTokenGivesUpAfterThirtySeconds(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	want := storeDown(5 * time.Second)
	_, err := mintRetrying(func() (api.MintItem, error) { calls++; return api.MintItem{}, want }, fc.clock(),
		"port49 token", &strings.Builder{})
	if err != want {
		t.Fatalf("err %v, want the broker's own", err)
	}
	var total time.Duration
	for _, d := range fc.slept {
		total += d
	}
	if total != 30*time.Second || calls != 7 {
		t.Fatalf("waited %v over %d calls, want 30s over 7", total, calls)
	}
}

// Any other failure ends at once: no wait, no second try.
func TestTokenRetriesNoOtherReason(t *testing.T) {
	for name, e := range map[string]error{
		"another outage": &agent.BrokerUnavailableError{Err: errors.New("agent: the broker is unreachable")},
		"a refusal":      &agent.APIError{Status: 503, Code: "revocation_busy", Detail: "d", RetryAfter: 5 * time.Second},
		"session over":   agent.ErrSessionOver,
		"no agent":       agent.ErrNoAgent,
	} {
		fc := &fakeClock{at: time.Unix(1000, 0)}
		calls := 0
		_, err := mintRetrying(func() (api.MintItem, error) { calls++; return api.MintItem{}, e }, fc.clock(),
			"port49 token", &strings.Builder{})
		if err != e || calls != 1 || len(fc.slept) != 0 {
			t.Errorf("%s: err %v, %d calls, waited %v; want the error at once", name, err, calls, fc.slept)
		}
	}
}

// A Retry-After longer than what is left of the 30s is not waited on: the
// whole call never overshoots 30s.
func TestTokenNeverOvershootsThirtySeconds(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	steps := []time.Duration{20 * time.Second, 20 * time.Second}
	start := fc.at
	_, err := mintRetrying(func() (api.MintItem, error) {
		calls++
		d := 20 * time.Second
		if calls <= len(steps) {
			d = steps[calls-1]
		}
		return api.MintItem{}, storeDown(d)
	}, fc.clock(), "port49 token", &strings.Builder{})
	if err == nil || fc.at.Sub(start) > 30*time.Second || calls != 2 {
		t.Fatalf("err %v after %d calls and %v, want to stop at the second refusal inside 30s", err, calls, fc.at.Sub(start))
	}
	if len(fc.slept) != 1 || fc.slept[0] != 20*time.Second {
		t.Fatalf("waited %v, want one 20s wait", fc.slept)
	}
}

// End to end through the socket: the agent's 503 store_unavailable with its
// Retry-After is waited out, the token is printed once, and the exit is 0.
func TestTokenCommandWaitsOutTheStartGate(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	defer func(c retryClock) { tokenRetryClock = c }(tokenRetryClock)
	tokenRetryClock = fc.clock()
	var n atomic.Int32
	sock := agentStub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/token" {
			http.NotFound(w, r) // the status read for the ceiling warning
			return
		}
		if n.Add(1) <= 2 {
			w.Header().Set("Retry-After", strconv.Itoa(3))
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(api.Error{Error: "store_unavailable", Detail: "the broker is unavailable just now (store_unavailable): wait; retry in 3s"})
			return
		}
		_ = json.NewEncoder(w).Encode(permit)
	}))
	var out, errb lockedBuffer
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	code := run([]string{"token", "leaf1"}, &out, &errb)
	if code != 0 || out.String() != "LOGINTOKEN\n" || n.Load() != 3 {
		t.Fatalf("code %d out %q err %q after %d calls", code, out.String(), errb.String(), n.Load())
	}
	if len(fc.slept) != 2 || fc.slept[0] != 3*time.Second {
		t.Fatalf("waited %v", fc.slept)
	}
}

// And when it never clears: the same exit code and retry wording as before
// the retry existed, after 30s of waiting, with the broker's detail.
func TestTokenCommandGivesUpWithTheSameWords(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	defer func(c retryClock) { tokenRetryClock = c }(tokenRetryClock)
	tokenRetryClock = fc.clock()
	sock := agentStub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(api.Error{Error: "store_unavailable", Detail: "gate closed; retry in 5s"})
	}))
	var out, errb lockedBuffer
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	code := run([]string{"token", "--json", "leaf1"}, &out, &errb)
	var f tokenFailure
	if code != 1 || json.Unmarshal([]byte(out.String()), &f) != nil || f.Error != "broker_unavailable" ||
		!strings.Contains(errb.String(), "gate closed; retry in 5s") || fc.at.Sub(time.Unix(1000, 0)) != 30*time.Second {
		t.Fatalf("code %d out %q err %q, waited %v", code, out.String(), errb.String(), fc.slept)
	}
}

// A proof (touch or sign-in) refused store_unavailable is not retried: a retry
// would ask the person to prove again unasked. Only the mint is retried.
func TestTokenDoesNotRetryAProofRefusedStoreUnavailable(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	want := &mfaUnprovedError{Err: storeDown(5 * time.Second)}
	_, err := mintRetrying(func() (api.MintItem, error) { calls++; return api.MintItem{}, want }, fc.clock(),
		"port49 token", &strings.Builder{})
	if err != want || calls != 1 || len(fc.slept) != 0 {
		t.Fatalf("err %v after %d calls, waits %v; want the proof's error at once", err, calls, fc.slept)
	}
}

// The retry line does not blame a restart: a store outage is refused the same
// way, and the operator must not be sent to the wrong place.
func TestTokenRetryLineIsNeutral(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	var errb strings.Builder
	_, _ = mintRetrying(func() (api.MintItem, error) {
		if calls++; calls == 1 {
			return api.MintItem{}, storeDown(5 * time.Second)
		}
		return permit, nil
	}, fc.clock(), "port49 token", &errb)
	got := errb.String()
	if !strings.Contains(got, "store is not ready (it may be starting or unreachable)") || strings.Contains(got, "broker is not ready") {
		t.Fatalf("retry line %q", got)
	}
}

var storeRefusedItem = api.MintItem{Device: "leaf1", Verdict: "deny", Reason: "store_unavailable"}

// An item the broker refused store_unavailable, one store call that missed its deadline, is tried again as the 503 is: the same
// waits and notice, until the device gives a login.
func TestTokenRetriesAnItemRefusedStoreUnavailable(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	var errb strings.Builder
	item, err := mintRetrying(func() (api.MintItem, error) {
		if calls++; calls <= 2 {
			return storeRefusedItem, nil
		}
		return permit, nil
	}, fc.clock(), "port49 token", &errb)
	if err != nil || item.Login != "LOGINTOKEN" || calls != 3 {
		t.Fatalf("item %+v err %v after %d calls", item, err, calls)
	}
	if len(fc.slept) != 2 || fc.slept[0] != 2*time.Second || fc.slept[1] != 4*time.Second {
		t.Fatalf("waited %v, want 2s and 4s", fc.slept)
	}
	if !strings.Contains(errb.String(), "retrying in 2s") || !strings.Contains(errb.String(), "retrying in 4s") ||
		strings.Contains(errb.String(), "LOGINTOKEN") {
		t.Fatalf("notice %q", errb.String())
	}
}

// No other denial is tried again, and a permit ends it.
func TestTokenRetriesNoOtherDenial(t *testing.T) {
	for _, reason := range []string{"no_grants_matched", "session_expired", "device_unknown", "candidate_cap_reached"} {
		fc := &fakeClock{at: time.Unix(1000, 0)}
		calls := 0
		it := api.MintItem{Device: "leaf1", Verdict: "deny", Reason: reason}
		got, err := mintRetrying(func() (api.MintItem, error) { calls++; return it, nil }, fc.clock(), "port49 token", &strings.Builder{})
		if err != nil || got != it || calls != 1 || len(fc.slept) != 0 {
			t.Errorf("%s: %d calls, waited %v, want one call", reason, calls, fc.slept)
		}
	}
}

// One budget of 30 s for the whole command, whichever way the broker refuses: a 503 and an item share it.
func TestTokenSharesOneBudgetBetweenTheTwoRefusals(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	start := fc.at
	_, _ = mintRetrying(func() (api.MintItem, error) {
		if calls++; calls%2 == 1 {
			return api.MintItem{}, storeDown(0)
		}
		return storeRefusedItem, nil
	}, fc.clock(), "port49 token", &strings.Builder{})
	if fc.at.Sub(start) > 30*time.Second || calls != 6 {
		t.Fatalf("%d calls over %v, want 6 inside 30s (waits of 2s, 4s, 8s, 8s and 8s)", calls, fc.at.Sub(start))
	}
}

// Jitter only adds time: never less than the broker's Retry-After, and the whole command still ends inside 30 s.
func TestTokenJitterOnlyAddsTime(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	clk := fc.clock()
	clk.jitter = func(base time.Duration) time.Duration { return base / 4 }
	calls := 0
	start := fc.at
	_, _ = mintRetrying(func() (api.MintItem, error) { calls++; return api.MintItem{}, storeDown(5 * time.Second) }, clk,
		"port49 token", &strings.Builder{})
	for _, d := range fc.slept {
		if d < 5*time.Second || d > 5*time.Second+5*time.Second/4 {
			t.Errorf("waited %v, want 5s plus at most a quarter", d)
		}
	}
	if len(fc.slept) == 0 || fc.at.Sub(start) > 30*time.Second {
		t.Fatalf("waited %v over %d calls", fc.slept, calls)
	}
}

// A retry that is told a second factor is needed after the first refusal ends the command with that first refusal, whole: the
// item or the error the person would have seen, so the terminal and --json agree.
func TestTokenStopsOnASpentProofWithTheFirstRefusal(t *testing.T) {
	need := &agent.MFARequiredError{Requirement: api.PerLoginMFA{Challenge: "c"}}
	for name, first := range map[string]struct {
		item api.MintItem
		err  error
	}{"an item": {storeRefusedItem, nil}, "a 503": {api.MintItem{}, storeDown(5 * time.Second)}} {
		fc := &fakeClock{at: time.Unix(1000, 0)}
		calls := 0
		item, err := mintRetrying(func() (api.MintItem, error) {
			if calls++; calls == 1 {
				return first.item, first.err
			}
			return api.MintItem{}, need
		}, fc.clock(), "port49 token", &strings.Builder{})
		if item != first.item || err != first.err || calls != 2 {
			t.Errorf("%s: item %+v err %v after %d calls, want the first refusal", name, item, err, calls)
		}
	}
}

// At most one proof per command: once the person has proved, a retry carries the same challenge and never proves again, and
// a spent proof (the broker asks for the factor again) is returned, not asked for.
func TestAtMostOneProofPerCommand(t *testing.T) {
	need := &agent.MFARequiredError{Requirement: api.PerLoginMFA{Challenge: "chal"}}
	run := func(answers []func(agent.TokenRequest) (api.MintItem, error)) (proofs int, challenges []string,
		item api.MintItem, err error) {
		st := &proofState{}
		n := 0
		tok := func(r agent.TokenRequest) (api.MintItem, error) {
			challenges = append(challenges, r.PerLoginMFAChallenge)
			n++
			return answers[n-1](r)
		}
		prove := func(api.PerLoginMFA) error { proofs++; return nil }
		fc := &fakeClock{at: time.Unix(1000, 0)}
		item, err = mintRetrying(func() (api.MintItem, error) {
			return mintProvedWith(tok, prove, agent.TokenRequest{Device: "leaf1"}, st)
		}, fc.clock(), "port49 token", &strings.Builder{})
		return
	}
	asked := func(agent.TokenRequest) (api.MintItem, error) { return api.MintItem{}, need }
	down := func(agent.TokenRequest) (api.MintItem, error) { return api.MintItem{}, storeDown(0) }
	ok := func(agent.TokenRequest) (api.MintItem, error) { return permit, nil }
	refused := func(agent.TokenRequest) (api.MintItem, error) { return storeRefusedItem, nil }

	// proved, then a 503: the retry carries the challenge, and nobody is asked again.
	proofs, ch, item, err := run([]func(agent.TokenRequest) (api.MintItem, error){asked, down, ok})
	if proofs != 1 || item.Login == "" || err != nil || strings.Join(ch, ",") != ",chal,chal" {
		t.Errorf("after a proof, a 503: %d proofs, challenges %q, item %+v err %v", proofs, ch, item, err)
	}
	// proved, then the broker says the factor is needed again: no second proof, the first refusal stands.
	proofs, _, _, err = run([]func(agent.TokenRequest) (api.MintItem, error){asked, down, asked})
	if proofs != 1 || !errors.As(err, new(*agent.StoreUnavailableError)) {
		t.Errorf("a spent proof: %d proofs, err %v, want 1 and the 503", proofs, err)
	}
	// not asked yet: an item refused store_unavailable first, then the factor is needed: it is asked, once.
	proofs, _, item, err = run([]func(agent.TokenRequest) (api.MintItem, error){refused, asked, ok})
	if proofs != 1 || item.Login == "" || err != nil {
		t.Errorf("a refusal before the first proof: %d proofs, item %+v err %v", proofs, item, err)
	}
}

// With no Retry-After the waits grow, 2s, 4s, then 8s, so a store that is down is asked less often and one try comes after the
// breaker's default 5s; nothing past the 30s.
func TestTokenWaitsGrowWithoutARetryAfter(t *testing.T) {
	fc := &fakeClock{at: time.Unix(1000, 0)}
	calls := 0
	_, _ = mintRetrying(func() (api.MintItem, error) { calls++; return storeRefusedItem, nil }, fc.clock(), "port49 token",
		&strings.Builder{})
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second, 8 * time.Second}
	if len(fc.slept) != len(want) || calls != 6 {
		t.Fatalf("waited %v over %d calls, want %v", fc.slept, calls, want)
	}
	for i := range want {
		if fc.slept[i] != want[i] {
			t.Fatalf("waited %v, want %v", fc.slept, want)
		}
	}
}
