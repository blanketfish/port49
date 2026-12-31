package store

import (
	"sort"
	"sync"
	"time"
)

// Freshness is how current a process's copy of the directory store is
// (plan 11a; spec §13 decision 51): whether its feeds run (the marks feed,
// and each other feed the process follows, Need), and the last time a read
// of the directory answered while they all did. A watch that runs and a
// store that answers a linearizable read leave the copy at most one check
// and one delivery behind. It is safe for concurrent use.
type Freshness struct {
	mu        sync.Mutex
	now       func() time.Time
	feedUp    bool
	others    map[string]bool // each other feed a confirmation needs (Need), and whether it runs
	confirmed time.Time
	snapshot  bool // the copy is a snapshot's, not yet reloaded from the directory
	checked   bool
	reachable bool
	why       string
	onConfirm func(time.Time)
	onReach   func(bool)
}

// Transition is what a check changed: nothing, the directory stopped
// answering, or it answered again after it had stopped.
type Transition int

const (
	Steady Transition = iota
	Stopped
	Resumed
)

// NewFreshness is a copy never confirmed, telling nothing until Tell.
func NewFreshness(now func() time.Time) *Freshness { return &Freshness{now: now} }

// Tell has onConfirm told each confirmation's time, and onReach each
// check's reachability when it changes or is first known (nil tells
// nothing): a run's metrics. Each is told what is known now, at once.
// The hooks are called under the lock, so their calls are in the checks'
// order: they must not call back into f.
func (f *Freshness) Tell(onConfirm func(time.Time), onReach func(bool)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onConfirm, f.onReach = onConfirm, onReach
	if onConfirm != nil && !f.confirmed.IsZero() {
		onConfirm(f.confirmed)
	}
	if onReach != nil && f.checked {
		onReach(f.reachable)
	}
}

// FeedUp is the marks feed's up hook (FollowMarks).
func (f *Freshness) FeedUp(up bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.feedUp = up
	if up {
		f.snapshot = false
	}
}

// Need has a confirmation also need each of feeds running (Up): a split
// broker's pins and logouts feeds (final review, M4). Each is down until
// its first Up.
func (f *Freshness) Need(feeds ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.others == nil {
		f.others = map[string]bool{}
	}
	for _, feed := range feeds {
		f.others[feed] = false
	}
}

// Up is the up hook of a feed Need named; one it did not name is ignored.
func (f *Freshness) Up(feed string, up bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.others[feed]; ok {
		f.others[feed] = up
	}
}

// Down is each feed not running, by name ("revocations" for the revocation marks feed),
// sorted after revocations.
func (f *Freshness) Down() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var down []string
	for feed, up := range f.others {
		if !up {
			down = append(down, feed)
		}
	}
	sort.Strings(down)
	if !f.feedUp {
		down = append([]string{"revocations"}, down...)
	}
	return down
}

// allUp is whether every feed runs; f.mu is held.
func (f *Freshness) allUp() bool {
	for _, up := range f.others {
		if !up {
			return false
		}
	}
	return f.feedUp
}

// Checked is a directory read's answer: nil confirms the copy while every
// feed runs. It returns Stopped when the directory stops answering (a
// first check that fails included), Resumed when it answers after a stop,
// and Steady otherwise.
func (f *Freshness) Checked(err error) Transition {
	f.mu.Lock()
	defer f.mu.Unlock()
	was, first := f.reachable, !f.checked
	f.checked, f.reachable = true, err == nil
	f.why = ""
	if err != nil {
		f.why = err.Error()
	}
	if err == nil && f.allUp() {
		f.confirmed = f.now()
		if f.onConfirm != nil {
			f.onConfirm(f.confirmed)
		}
	}
	if (first || was != f.reachable) && f.onReach != nil {
		f.onReach(f.reachable)
	}
	switch {
	case !f.reachable && (first || was):
		return Stopped
	case f.reachable && !first && !was:
		return Resumed
	}
	return Steady
}

// Age is how long since the copy was last confirmed, and false before
// the first confirmation.
func (f *Freshness) Age() (time.Duration, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.confirmed.IsZero() {
		return 0, false
	}
	return f.now().Sub(f.confirmed), true
}

// Reachable is whether the last read answered, and its error's text when
// it did not.
func (f *Freshness) Reachable() (bool, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reachable, f.why
}

// Seed is a copy loaded from a snapshot confirmed at at (plan 11a, R19):
// Age counts from at, and Snapshot reports true until the marks feed's
// load from the directory succeeds (FeedUp). It tells onConfirm, as a
// confirmation does.
func (f *Freshness) Seed(at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmed, f.snapshot = at, true
	if f.onConfirm != nil {
		f.onConfirm(at)
	}
}

// Snapshot reports whether the copy is a snapshot's, not yet reloaded from
// the directory.
func (f *Freshness) Snapshot() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshot
}

// Confirmed is when the copy was last confirmed (a snapshot's time while it
// is one), and false before the first.
func (f *Freshness) Confirmed() (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.confirmed, !f.confirmed.IsZero()
}
