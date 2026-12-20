package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/decision"
)

// storeRetryBudget is how long `port49 token` keeps trying a mint refused
// store_unavailable.
const storeRetryBudget = 30 * time.Second

// defaultWait is the wait before retry number n (from 0) when the reply names
// none: 2s, 4s, then 8s. Longer than the breaker's 5s from the third try, so a
// circuit that opened for a moment has had its probe.
func defaultWait(n int) time.Duration {
	return min(2*time.Second<<min(n, 2), 8*time.Second)
}

// retryClock is the time `port49 token` waits by; tests replace it so no test
// sleeps. jitter, when set, is the extra time added to a wait of base so that a
// fleet of clients does not retry in step: it only adds, never takes away.
type retryClock struct {
	now    func() time.Time
	sleep  func(time.Duration)
	jitter func(base time.Duration) time.Duration
}

// spread is the production jitter: up to a quarter of the wait, on top of it.
func spread(base time.Duration) time.Duration { return rand.N(base/4 + 1) }

var tokenRetryClock = retryClock{now: time.Now, sleep: time.Sleep, jitter: spread}

// refusedForTheStore is whether this answer is the broker not reaching its
// store: the whole request refused 503 store_unavailable (its start gate or an
// unreachable store, spec §5.7), or this device's item denied store_unavailable
// (one store call that missed its deadline). Nothing else is tried again, and
// not a proof (touch or sign-in) refused the same way, which would ask the
// person to prove again unasked.
func refusedForTheStore(item api.MintItem, err error) (retryAfter time.Duration, yes bool) {
	if err != nil {
		var su *agent.StoreUnavailableError
		var unproved *mfaUnprovedError
		if !errors.As(err, &su) || errors.As(err, &unproved) {
			return 0, false
		}
		return su.RetryAfter, true
	}
	return 0, item.Verdict == "deny" && item.Reason == string(decision.StoreUnavailable)
}

// mintRetrying is mint, run again while the broker refuses it for its store:
// after the reply's Retry-After, or 2s, 4s, then 8s when it carries none (the
// fourth try always comes after the breaker's default 5s), plus a little
// jitter, for up to 30s from the first try, whichever of the two ways it
// refuses (one budget for both). Each try is a new mint under a new key: the
// broker keeps nothing of a refused item to replay, and a retry under the key
// could meet idempotency_in_progress for a minute. A write that landed without
// an answer leaves a token nobody holds, which expires by itself (15 minutes
// at most) and counts toward token.candidate_cap meanwhile: seven tries
// against the default cap of 8, if every write landed late. A wait that would
// pass the 30s is not made: the last answer stands, as it did before the
// retry existed.
//
// A retry that is told a second factor is needed after a refusal ends the
// command with that first refusal, whole: the person has been asked at most
// once (mint is a mintProvedWith under one proofState), and a spent proof is not
// asked for again.
func mintRetrying(mint func() (api.MintItem, error), clk retryClock, cmd string, stderr io.Writer) (api.MintItem, error) {
	start := clk.now()
	var firstItem api.MintItem
	var firstErr error
	refused := false
	tries := 0 // waits made so far
	for {
		item, err := mint()
		var need *agent.MFARequiredError
		if refused && errors.As(err, &need) {
			return firstItem, firstErr
		}
		after, again := refusedForTheStore(item, err)
		if !again {
			return item, err
		}
		if !refused {
			firstItem, firstErr, refused = item, err, true
		}
		wait := cmp.Or(after, defaultWait(tries))
		tries++
		left := storeRetryBudget - clk.now().Sub(start)
		if wait > left {
			return item, err
		}
		if clk.jitter != nil {
			wait += min(clk.jitter(wait), left-wait)
		}
		fmt.Fprintf(stderr, "%s: the broker's store is not ready (it may be starting or unreachable); retrying in %ds\n", cmd, int(wait/time.Second))
		clk.sleep(wait)
	}
}
