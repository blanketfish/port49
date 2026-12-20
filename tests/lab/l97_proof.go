package lab

import "time"

// The proof that the router was using port49 around a local console cell, written over an interface so the loop can be
// tested without a device (it had never run on one when it was written).

// l97ProofTry is one attempt at proving the router is using port49 for a state.
type l97ProofTry interface {
	// Try makes one attempt and reports whether port49 recorded the answer for the state.
	Try() bool
	Now() time.Time
	Sleep(d time.Duration)
}

// l97ProofLoop tries until a try succeeds or limit has passed. It reports whether a try succeeded and how many were made.
func l97ProofLoop(p l97ProofTry, limit, every time.Duration) (ok bool, tries int) {
	start := p.Now()
	for {
		tries++
		if p.Try() {
			return true, tries
		}
		if p.Now().Sub(start) > limit {
			return false, tries
		}
		p.Sleep(every)
	}
}

// l97CellSteps is one local console cell with its proof on both sides.
type l97CellSteps interface {
	// Before proves the router is using port49 now.
	Before() bool
	// Run does the console login and reads what came of it.
	Run()
	// After proves the router was still using port49.
	After() bool
	Now() time.Time
}

// l97ProvedCell's answer. Missing is empty when both proofs held on the same pass; Redos is how many passes were thrown
// away because the after-proof failed.
type l97ProvedCell struct {
	Missing string
	Redos   int
}

const (
	l97MaxRedos        = 2
	l97StopBeforeEnd   = 15 * time.Minute
	l97GiveUpAfterMiss = 2
)

// l97ProvedCellRun does the cell. A failed before-proof ends it. A failed after-proof means the router may have been
// answering locally during the pass, so the whole cell (before-proof, console, after-proof) is done again, up to
// l97MaxRedos times. No pass starts within l97StopBeforeEnd of the deadline.
func l97ProvedCellRun(s l97CellSteps, deadline time.Time) l97ProvedCell {
	var r l97ProvedCell
	for {
		if !deadline.IsZero() && s.Now().After(deadline.Add(-l97StopBeforeEnd)) {
			r.Missing = "out_of_time"
			return r
		}
		if !s.Before() {
			r.Missing = "router_not_proved_using_port49"
			return r
		}
		s.Run()
		if s.After() {
			return r
		}
		if r.Redos >= l97MaxRedos {
			r.Missing = "router_not_proved_using_port49"
			return r
		}
		r.Redos++
	}
}

// l97ProofGate gives a state up when its proof has failed l97GiveUpAfterMiss times in a row, so a run does not spend
// the hours it has on a state the router is not serving. A success, or any change to the daemon or the config, clears it.
type l97ProofGate struct {
	state string
	fails int
}

func (g *l97ProofGate) Blocked(state string) bool {
	return g.state == state && g.fails >= l97GiveUpAfterMiss
}

// Record notes the end of a proof loop for the state.
func (g *l97ProofGate) Record(state string, ok bool) {
	if ok {
		g.state, g.fails = "", 0
		return
	}
	if g.state != state {
		g.state, g.fails = state, 0
	}
	g.fails++
}

func (g *l97ProofGate) Clear() { g.state, g.fails = "", 0 }

// l97OutOfTime reports whether no new cell should start: now is within l97StopBeforeEnd of the deadline.
func l97OutOfTime(now, deadline time.Time) bool {
	return !deadline.IsZero() && now.After(deadline.Add(-l97StopBeforeEnd))
}

// l97FuncCell is an l97CellSteps made of functions.
type l97FuncCell struct {
	before, after func() bool
	run           func()
	now           func() time.Time
}

func (f *l97FuncCell) Before() bool   { return f.before() }
func (f *l97FuncCell) Run()           { f.run() }
func (f *l97FuncCell) After() bool    { return f.after() }
func (f *l97FuncCell) Now() time.Time { return f.now() }

// l97ProbeRecordsOK reads the records a login of a made-up user with a wrong password drew, as "verdict reason". With
// port49 up it is a denial for token_not_found and nothing about the store. With the store down every answer is
// store_unavailable. Anything else is not the state the proof is for.
func l97ProbeRecordsOK(state string, recs []string) bool {
	if len(recs) == 0 {
		return false
	}
	switch state {
	case "up":
		found := false
		for _, r := range recs {
			_, reason := l96Verdict(r)
			if reason == "store_unavailable" {
				return false
			}
			found = found || reason == "token_not_found"
		}
		return found
	case "error":
		for _, r := range recs {
			if _, reason := l96Verdict(r); reason != "store_unavailable" {
				return false
			}
		}
		return true
	}
	return false
}
