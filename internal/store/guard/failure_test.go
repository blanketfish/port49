package guard

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

// A failed call comes back as the error it was, now carrying the outcome the guard counted for it: the word the
// decision log's store_outcome says and the metric's outcome label holds. The error's text does not change.
func TestEveryFailedCallCarriesTheOutcomeItWasCountedAs(t *testing.T) {
	type try struct {
		name string
		want string
		run  func(t *testing.T) (error, string) // the error, and the text it had before the guard wrapped it
	}
	one := func(inner *stuck, mod func(*Config), call func(g store.Store) error) func(*testing.T) (error, string) {
		return func(t *testing.T) (error, string) {
			var said, gone told
			c := config(&said, &gone)
			if mod != nil {
				mod(&c)
			}
			return call(Wrap(inner, c)), ""
		}
	}
	get := func(g store.Store) error { _, err := g.GetContext(context.Background(), k); return err }
	boom := errors.New("etcd 10.9.8.7:2379 said boom")
	tries := []try{
		{"a store that does not answer", store.OutcomeTimeout, one(&stuck{delay: time.Hour}, nil, get)},
		{"a store that cannot serve", store.OutcomeUnavailable, one(&stuck{err: store.ErrUnavailable}, nil, get)},
		{"a store that refuses this identity", store.OutcomeRefused, one(&stuck{err: store.ErrRefused}, nil, get)},
		{"an answer that is none of the above", store.OutcomeError, one(&stuck{err: boom}, nil, get)},
		{"a caller's deadline mid-call", store.OutcomeDeadline, one(&stuck{delay: time.Hour}, func(c *Config) { c.CallTimeout = time.Hour },
			func(g store.Store) error {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
				defer cancel()
				_, err := g.GetContext(ctx, k)
				return err
			})},
		{"a caller's deadline already past", store.OutcomeDeadlineOnEntry, one(&stuck{}, nil, func(g store.Store) error {
			ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer cancel()
			_, err := g.GetContext(ctx, k)
			return err
		})},
		{"a caller that went away", store.OutcomeCanceled, one(&stuck{delay: time.Hour}, func(c *Config) { c.CallTimeout = time.Hour },
			func(g store.Store) error {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(10*time.Millisecond, cancel)
				_, err := g.GetContext(ctx, k)
				return err
			})},
		{"an open circuit", store.OutcomeCircuitOpen, one(&stuck{err: store.ErrUnavailable}, func(c *Config) { c.OpenFor = time.Hour },
			func(g store.Store) error {
				var err error
				for i := 0; i < 4; i++ {
					err = get(g)
				}
				return err
			})},
		{"a feed that is behind", store.OutcomeFeedBehind, func(t *testing.T) (error, string) {
			var said, gone told
			return get(Wrap(fenceTimeout{}, config(&said, &gone))), ""
		}},
	}
	for _, tc := range tries {
		t.Run(tc.name, func(t *testing.T) {
			err, _ := tc.run(t)
			if err == nil || store.OutcomeOf(err) != tc.want {
				t.Fatalf("outcome %q, want %q (err %v)", store.OutcomeOf(err), tc.want, err)
			}
		})
	}
}

// Saturated is a call the guard never sent: every slot was held for as long as the call could wait.
func TestASaturatedCallCarriesItsOutcome(t *testing.T) {
	var said, gone told
	inner := &stuck{hold: make(chan struct{})}
	c := config(&said, &gone)
	c.CallTimeout, c.Failures = time.Hour, 1
	g := Wrap(inner, c)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); g.GetContext(context.Background(), k) }()
	}
	eventually(t, "both context slots held", func() bool { return inner.count() == 2 })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	_, err := g.GetContext(ctx, k)
	cancel()
	if store.OutcomeOf(err) != store.OutcomeSaturated {
		t.Fatalf("outcome %q (err %v)", store.OutcomeOf(err), err)
	}
	close(inner.hold)
	wg.Wait()
}

// An answer is not a failure: it carries no outcome, and neither does a call that succeeded.
func TestAnAnswerCarriesNoOutcome(t *testing.T) {
	var said, gone told
	for _, err := range []error{nil, store.ErrNotFound, store.ErrConflict, store.ErrPastGrace} {
		g := Wrap(&stuck{err: err}, config(&said, &gone))
		_, got := g.GetContext(context.Background(), k)
		if o := store.OutcomeOf(got); o != "" || !errors.Is(got, err) {
			t.Errorf("%v came back as %v with outcome %q", err, got, o)
		}
	}
}

// The text of a failure is the text it had: the wrap adds the outcome and nothing to what is printed.
func TestTheWrapDoesNotChangeTheText(t *testing.T) {
	var said, gone told
	boom := errors.New("etcd 10.9.8.7:2379 said boom")
	_, got := Wrap(&stuck{err: boom}, config(&said, &gone)).GetContext(context.Background(), k)
	if got.Error() != boom.Error() || !errors.Is(got, boom) {
		t.Fatalf("text %q, want %q", got, boom)
	}
}

// The outcome words are the metric's: the guard counts exactly the failed outcomes the store package names, plus the
// answers, and nothing else.
func TestTheOutcomeWordsAreTheMetricsWords(t *testing.T) {
	want := append([]string{"ok", "not_found", "conflict"}, store.FailedOutcomes...)
	got := slices.Clone(outcomes)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("outcomes %v, want %v", got, want)
	}
}

// A word the store package does not name is no outcome: OutcomeOf leaves it out.
func TestAnUnknownOutcomeIsLeftOut(t *testing.T) {
	if o := store.OutcomeOf(&store.CallFailure{Outcome: "weird\n", Err: errors.New("x")}); o != "" {
		t.Fatalf("got %q", o)
	}
	if o := store.OutcomeOf(errors.New("x")); o != "" {
		t.Fatalf("got %q", o)
	}
}
