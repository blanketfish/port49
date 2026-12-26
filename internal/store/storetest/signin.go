package storetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
)

// SignInAttemptsCountInAFixedWindow: the window starts at the first attempt,
// a later attempt does not move its end, and past the end the count starts
// again; undo never goes below zero; clear returns what it held.
func SignInAttemptsCountInAFixedWindow(t *testing.T, b Backend) {
	ctx := context.Background()
	var mu sync.Mutex
	now := t0
	s := b.New(t, func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	const k = "principal:user:alice@example.com"
	for i := 1; i <= 3; i++ {
		n, end, err := s.NoteSignInAttempt(ctx, k, 15*time.Minute)
		if err != nil || n != i || !end.Equal(t0.Add(15*time.Minute)) {
			t.Fatalf("attempt %d: %d %s %v", i, n, end, err)
		}
		mu.Lock()
		now = now.Add(time.Minute)
		mu.Unlock()
	}
	if err := s.UndoSignInAttempt(ctx, k); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ClearSignInAttempts(ctx, k); err != nil || n != 2 {
		t.Fatalf("cleared %d %v", n, err)
	}
	if err := s.UndoSignInAttempt(ctx, k); err != nil {
		t.Fatalf("undo with none: %v", err)
	}
	if n, _, _ := s.NoteSignInAttempt(ctx, k, 15*time.Minute); n != 1 {
		t.Fatalf("after clear: %d", n)
	}
	mu.Lock()
	now = now.Add(16 * time.Minute)
	mu.Unlock()
	if n, end, _ := s.NoteSignInAttempt(ctx, k, 15*time.Minute); n != 1 || !end.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("a new window: %d %s", n, end)
	}
}

// SignInAttemptsCountEveryRacer: fifty attempts at once are fifty counts,
// each racer told a distinct count (Review Focus 3).
func SignInAttemptsCountEveryRacer(t *testing.T, b Backend) {
	ctx := context.Background()
	s := b.New(t, func() time.Time { return t0 })
	const k = "source:192.0.2.0/32"
	var wg sync.WaitGroup
	seen := make(chan int, 50)
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, _, err := s.NoteSignInAttempt(ctx, k, time.Minute)
			if err != nil {
				t.Error(err)
			}
			seen <- n
		}()
	}
	wg.Wait()
	close(seen)
	got := map[int]bool{}
	for n := range seen {
		if got[n] {
			t.Fatalf("two racers told %d", n)
		}
		got[n] = true
	}
	if len(got) != 50 || !got[50] {
		t.Fatalf("%d distinct counts", len(got))
	}
}

// tryClock is a store clock a test moves.
type tryClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *tryClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *tryClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

const tryKey = "principal:user:alice@example.com"

// SignInTriesFollowTheSchedule: the first free-1 tries start no wait, the
// Fth starts 1 minute, then 5, 15, and 60 for every later one; a try inside
// a wait is refused and counts nothing; after a wait one try is judged.
func SignInTriesFollowTheSchedule(t *testing.T, b Backend) {
	ctx := context.Background()
	c := &tryClock{now: t0}
	s := b.New(t, c.Now)
	for i := 1; i <= 4; i++ {
		got, err := s.NoteSignInTry(ctx, tryKey, 5)
		if err != nil || got.Held || got.N != i || !got.Until.IsZero() {
			t.Fatalf("try %d: %+v %v", i, got, err)
		}
	}
	for i, want := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, time.Hour, time.Hour} {
		got, err := s.NoteSignInTry(ctx, tryKey, 5)
		if err != nil || got.Held || got.N != 5+i || !got.Until.Equal(c.Now().Add(want)) {
			t.Fatalf("try %d: %+v %v, want a wait of %v", 5+i, got, err, want)
		}
		end := got.Until
		c.Add(want / 2)
		held, err := s.NoteSignInTry(ctx, tryKey, 5)
		if err != nil || !held.Held || !held.Until.Equal(end) {
			t.Fatalf("inside the wait after try %d: %+v %v", 5+i, held, err)
		}
		c.Add(want / 2) // the wait is over
	}
}

// SignInHeldTriesWriteNothing: a refused try does not count, does not move
// the wait, and does not extend the count's 24 hours.
func SignInHeldTriesWriteNothing(t *testing.T, b Backend) {
	ctx := context.Background()
	c := &tryClock{now: t0}
	s := b.New(t, c.Now)
	var wait store.SignInTry
	for range 5 {
		got, err := s.NoteSignInTry(ctx, tryKey, 5)
		if err != nil {
			t.Fatal(err)
		}
		wait = got
	}
	c.Add(30 * time.Second)
	for range 3 {
		held, err := s.NoteSignInTry(ctx, tryKey, 5)
		if err != nil || !held.Held || !held.Until.Equal(wait.Until) || held.N != 0 {
			t.Fatalf("held: %+v %v", held, err)
		}
	}
	c.Add(29 * time.Second) // 59 s: still inside the minute; a last refused try
	if held, _ := s.NoteSignInTry(ctx, tryKey, 5); !held.Held {
		t.Fatalf("not held at 59 s: %+v", held)
	}
	// The refused tries did not move the 24 hours: they end 24 h after the
	// 5th try, not after the last refused one.
	c.Add(24*time.Hour - 59*time.Second + time.Second)
	got, err := s.NoteSignInTry(ctx, tryKey, 5)
	if err != nil || got.Held || got.N != 1 {
		t.Fatalf("24 h after the last counted try: %+v %v", got, err)
	}
}

// SignInTriesEndAfter24Hours: the count ends 24 hours after the last
// counted try, and a counted try moves that end.
func SignInTriesEndAfter24Hours(t *testing.T, b Backend) {
	ctx := context.Background()
	c := &tryClock{now: t0}
	s := b.New(t, c.Now)
	for range 3 {
		if _, err := s.NoteSignInTry(ctx, tryKey, 5); err != nil {
			t.Fatal(err)
		}
	}
	c.Add(23 * time.Hour)
	if got, _ := s.NoteSignInTry(ctx, tryKey, 5); got.N != 4 {
		t.Fatalf("within the life: %+v", got)
	}
	c.Add(23 * time.Hour) // 46 h after the first, 23 after the last
	if got, _ := s.NoteSignInTry(ctx, tryKey, 5); got.N != 5 {
		t.Fatalf("a counted try moves the end: %+v", got)
	}
	c.Add(24*time.Hour + time.Second) // 24 h after the last counted try
	got, err := s.NoteSignInTry(ctx, tryKey, 5)
	if err != nil || got.Held || got.N != 1 || !got.Until.IsZero() {
		t.Fatalf("after the life: %+v %v", got, err)
	}
}

// SignInTriesCountEveryRacer: fifty tries at once, free 5: five are counted
// (each its own count, one of them starts the wait), the rest are refused.
func SignInTriesCountEveryRacer(t *testing.T, b Backend) {
	ctx := context.Background()
	s := b.New(t, func() time.Time { return t0 })
	var wg sync.WaitGroup
	out := make(chan store.SignInTry, 50)
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.NoteSignInTry(ctx, tryKey, 5)
			if err != nil {
				t.Error(err)
			}
			out <- got
		}()
	}
	wg.Wait()
	close(out)
	counted, held, starters := map[int]bool{}, 0, 0
	for got := range out {
		switch {
		case got.Held:
			held++
		case counted[got.N]:
			t.Fatalf("two tries counted as %d", got.N)
		default:
			counted[got.N] = true
			if !got.Until.IsZero() {
				starters++
			}
		}
	}
	if len(counted) != 5 || held != 45 || starters != 1 || !counted[5] {
		t.Fatalf("counted %v, held %d, starters %d", counted, held, starters)
	}
}

// SignInTriesGiveBack: undo gives back a counted try; the one that started
// a wait takes its wait with it, even with a second try refused meanwhile;
// when a later try has been counted the later wait stays.
func SignInTriesGiveBack(t *testing.T, b Backend) {
	ctx := context.Background()
	c := &tryClock{now: t0}
	s := b.New(t, c.Now)
	var last store.SignInTry
	for range 3 {
		last, _ = s.NoteSignInTry(ctx, tryKey, 5)
	}
	if err := s.UndoSignInTry(ctx, tryKey, last); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NoteSignInTry(ctx, tryKey, 5); got.N != 3 {
		t.Fatalf("after a give back: %+v", got)
	}
	for range 1 {
		last, _ = s.NoteSignInTry(ctx, tryKey, 5)
	}
	starter, _ := s.NoteSignInTry(ctx, tryKey, 5) // the 5th
	if starter.N != 5 || starter.Until.IsZero() {
		t.Fatalf("the 5th: %+v", starter)
	}
	if held, _ := s.NoteSignInTry(ctx, tryKey, 5); !held.Held { // a second try in flight
		t.Fatalf("not held: %+v", held)
	}
	if err := s.UndoSignInTry(ctx, tryKey, starter); err != nil {
		t.Fatal(err)
	}
	again, _ := s.NoteSignInTry(ctx, tryKey, 5)
	if again.Held || again.N != 5 || !again.Until.Equal(c.Now().Add(time.Minute)) {
		t.Fatalf("after giving back the starter: %+v", again)
	}
	// A later counted try's wait is not the starter's: undo leaves it.
	c.Add(time.Minute)
	sixth, _ := s.NoteSignInTry(ctx, tryKey, 5)
	if sixth.N != 6 || !sixth.Until.Equal(c.Now().Add(5*time.Minute)) {
		t.Fatalf("the 6th: %+v", sixth)
	}
	if err := s.UndoSignInTry(ctx, tryKey, again); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.NoteSignInTry(ctx, tryKey, 5); !held.Held || !held.Until.Equal(sixth.Until) {
		t.Fatalf("the later wait must stay: %+v", held)
	}
	// Never below zero, and none is no error.
	if err := s.UndoSignInTry(ctx, "principal:nobody", store.SignInTry{N: 1}); err != nil {
		t.Fatal(err)
	}
}

// SignInTriesClear: clear returns the count and ends the wait; none, or one
// past its life, is 0.
func SignInTriesClear(t *testing.T, b Backend) {
	ctx := context.Background()
	c := &tryClock{now: t0}
	s := b.New(t, c.Now)
	if n, err := s.ClearSignInTries(ctx, tryKey); err != nil || n != 0 {
		t.Fatalf("none: %d %v", n, err)
	}
	for range 5 {
		s.NoteSignInTry(ctx, tryKey, 5)
	}
	if n, err := s.ClearSignInTries(ctx, tryKey); err != nil || n != 5 {
		t.Fatalf("cleared %d %v", n, err)
	}
	if got, _ := s.NoteSignInTry(ctx, tryKey, 5); got.Held || got.N != 1 {
		t.Fatalf("after clear: %+v", got)
	}
	c.Add(25 * time.Hour)
	if n, _ := s.ClearSignInTries(ctx, tryKey); n != 0 {
		t.Fatalf("past its life: %d", n)
	}
	if _, err := s.NoteSignInTry(ctx, "", 5); err == nil {
		t.Fatal("an empty key is refused")
	}
}

// SignInWaitNeverLongerThanScheduled: a clock stepped back does not make a wait
// longer than its schedule.
func SignInWaitNeverLongerThanScheduled(t *testing.T, b Backend) {
	ctx := context.Background()
	c := &tryClock{now: t0}
	s := b.New(t, c.Now)
	for range 5 {
		s.NoteSignInTry(ctx, tryKey, 5)
	}
	c.Add(-10 * time.Hour)
	if got, _ := s.NoteSignInTry(ctx, tryKey, 5); got.Held && got.Until.Sub(c.Now()) > time.Hour {
		t.Errorf("the clock went back 10 h: held for %s", got.Until.Sub(c.Now()))
	}
}

// SignInTriesRaceWithGiveBack: racers that count and give back: never more than 5 stand, and after all is given back nothing is held.
func SignInTriesRaceWithGiveBack(t *testing.T, b Backend) {
	ctx := context.Background()
	s := b.New(t, func() time.Time { return t0 })
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g, err := s.NoteSignInTry(ctx, tryKey, 5)
			if err != nil {
				t.Error(err)
				return
			}
			if !g.Held {
				if err := s.UndoSignInTry(ctx, tryKey, g); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	got, err := s.NoteSignInTry(ctx, tryKey, 5)
	if err != nil || got.Held || got.N != 1 {
		t.Errorf("everything given back, yet: %+v %v", got, err)
	}
}
