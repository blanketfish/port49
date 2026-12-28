package inventory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/bundle"
)

// A sync, a dry run and an approval are started with POST /v1/runs and asked about with GET /v1/runs/{run}, so that a command
// through the broker never holds its one connection for the minutes a sync can take (plan 2026-12-27, D8). The run belongs to
// the service, not to the request that started it: a caller that goes away leaves it running.

// RunRequest is POST /v1/runs. Person is only from a broker, which has checked the person's right and, for an approval, the touch.
type RunRequest struct {
	Person  string    `json:"person,omitempty"`
	DryRun  bool      `json:"dry_run,omitempty"`
	Approve *Approval `json:"approve,omitempty"`
}

// Approval is what a person approves: the list they were shown by its ID, and how many devices it had for them, so that a list that
// changed in between is refused before a touch is asked for. No device is the whole list.
type Approval struct {
	ID      string   `json:"id"`
	Count   int      `json:"count"`
	Devices []string `json:"devices,omitempty"`
}

// The states of a run.
const (
	RunWaiting = "waiting"
	RunRunning = "running"
	RunDone    = "done"
)

// RunState is what GET /v1/runs/{run} and the start of a run answer. Error is the word of a run that did not start after all.
type RunState struct {
	Run    string  `json:"run"`
	State  string  `json:"state"`
	Result *Result `json:"result,omitempty"`
	Error  string  `json:"error,omitempty"`
}

var (
	// ErrBusy is a start while the queue of runs is full.
	ErrBusy = errors.New("port49-inventory is busy with other syncs")
	// ErrUnknownRun is a question about a run that the service doesn't have: one that it forgot, or from before a restart.
	ErrUnknownRun = errors.New("the service has no run with this number")
	// ErrWrongCount is an approval of a number of devices other than the list has for it.
	ErrWrongCount = errors.New("the list has another number of devices")
	// ErrNoRun is a start after the service began to stop.
	ErrNoRun = errors.New("port49-inventory is stopping")
)

const (
	// maxQueued is how many runs of the local socket and approvals wait for their turn, and maxQueuedPeople how many of everyone else's.
	maxQueued       = 8
	maxQueuedPeople = 4
	// keptRuns is how many finished runs are remembered.
	keptRuns = 32
)

// Runs is the service's runs, one at a time: the syncer's lock decides what a sync does, and this decides who waits for it.
type Runs struct {
	s   *Syncer
	log io.Writer
	ctx context.Context
	end context.CancelFunc
	wg  sync.WaitGroup

	mu       sync.Mutex
	byID     map[string]*run
	queue    []*run
	finished []string // the done runs, oldest first
	active   bool
	closed   bool
}

type run struct {
	id     string
	state  string
	ahead  bool // goes before the dry runs and syncs of people: the local socket's and an approval, or one that one of them joined
	plain  bool // a sync with no dry run and no approval: a second one that asks while this waits joins it
	req    RunRequest
	who    string // the person and the broker that asked, or the local caller, as the log says it
	result *Result
	err    error
}

// NewRuns is the runs of s. They end with Close, which a shutdown calls.
func NewRuns(s *Syncer, log io.Writer) *Runs {
	ctx, end := context.WithCancel(context.Background())
	return &Runs{s: s, log: log, ctx: ctx, end: end, byID: map[string]*run{}}
}

// Close cancels the runs and waits for the one that runs to end.
func (rs *Runs) Close() {
	rs.mu.Lock()
	rs.closed = true
	rs.queue = nil
	rs.mu.Unlock()
	rs.end()
	rs.wg.Wait()
}

// Start begins a run for caller, the name of the certificate that asked, or joins one. An approval is checked against the list as it was
// shown before anything starts, so that the refusal is at once, whatever runs.
func (rs *Runs) Start(req RunRequest, caller string) (RunState, error) {
	who := caller
	if req.Person != "" {
		who = req.Person + " (through " + caller + ")"
	}
	if req.Approve != nil {
		if req.DryRun {
			return RunState{}, errors.New("a run is a dry run or an approval, not both")
		}
		if err := rs.s.CheckApproval(*req.Approve); err != nil {
			fmt.Fprintf(rs.log, "port49-inventory: %s asked to approve list %s, and it was refused: %s\n", who, req.Approve.ID, err)
			return RunState{}, err
		}
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.closed {
		return RunState{}, ErrNoRun
	}
	plain := !req.DryRun && req.Approve == nil
	ahead := first(req)
	var inClass int
	for _, q := range rs.queue {
		if q.ahead == ahead {
			inClass++
		}
		// A plain sync joins one that waits, and so does a person's dry run: a read that needs no touch, asked again, is the same read.
		if plain && q.plain || req.DryRun && req.Person != "" && q.req.DryRun && q.req.Person == req.Person {
			q.ahead = q.ahead || ahead // root that joins a person's sync is not left behind the dry runs that wait
			rs.joined(q, who)
			return q.stateLocked(), nil
		}
	}
	// Each class has places of its own: what a person's dry runs fill is not what root's sync or an approval waits for.
	if inClass >= map[bool]int{true: maxQueued, false: maxQueuedPeople}[ahead] {
		return RunState{}, ErrBusy
	}
	r := &run{id: newRunID(), state: RunWaiting, plain: plain, ahead: ahead, req: req, who: who}
	rs.byID[r.id] = r
	rs.queue = append(rs.queue, r)
	rs.say(r)
	rs.pump()
	return r.stateLocked(), nil
}

// first is whether a request goes ahead of the dry runs and syncs of people: what the local socket asks, and an approval.
func first(req RunRequest) bool { return req.Approve != nil || req.Person == "" }

// joined says in the log that who asked for what r already is, so that the second person is in it too.
func (rs *Runs) joined(r *run, who string) {
	fmt.Fprintf(rs.log, "port49-inventory: %s asked for the same, and joined run %s, which waits\n", who, r.id)
}

// say is the log's line for a start, before it runs, so that a run that stops the service leaves a trace of who asked.
func (rs *Runs) say(r *run) {
	switch {
	case r.req.Approve != nil:
		fmt.Fprintf(rs.log, "port49-inventory: %s asked to approve list %s: %s (run %s)\n", r.who, r.req.Approve.ID, countOf(r.req.Approve.Count), r.id)
	case r.req.DryRun:
		fmt.Fprintf(rs.log, "port49-inventory: dry run requested by %s (run %s)\n", r.who, r.id)
	default:
		fmt.Fprintf(rs.log, "port49-inventory: sync requested by %s (run %s)\n", r.who, r.id)
	}
}

// State is the run, or ErrUnknownRun.
func (rs *Runs) State(id string) (RunState, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	r, ok := rs.byID[id]
	if !ok {
		return RunState{}, ErrUnknownRun
	}
	return r.stateLocked(), nil
}

func (r *run) stateLocked() RunState {
	st := RunState{Run: r.id, State: r.state, Result: r.result}
	if r.err != nil {
		st.Error = allowErrors[r.err]
	}
	return st
}

// pump starts the next run if none runs. Called under mu.
func (rs *Runs) pump() {
	if rs.active || rs.closed || len(rs.queue) == 0 {
		return
	}
	i := slices.IndexFunc(rs.queue, func(q *run) bool { return q.ahead })
	if i < 0 {
		i = 0
	}
	r := rs.queue[i]
	rs.queue = slices.Delete(rs.queue, i, i+1)
	rs.active, r.state = true, RunRunning
	rs.wg.Add(1)
	go func() {
		defer rs.wg.Done()
		res, err := rs.exec(r)
		rs.mu.Lock()
		defer rs.mu.Unlock()
		r.result, r.err, r.state = res, err, RunDone
		rs.active = false
		rs.finished = append(rs.finished, r.id)
		for len(rs.finished) > keptRuns {
			delete(rs.byID, rs.finished[0])
			rs.finished = rs.finished[1:]
		}
		rs.pump()
	}()
}

// exec does what r asks. The caller of Approve is the person, as the log says it, with the broker.
func (rs *Runs) exec(r *run) (*Result, error) {
	switch {
	case r.req.Approve != nil:
		res, err := rs.s.Approve(rs.ctx, r.who, r.req.Approve.ID, r.req.Approve.Devices)
		if err != nil {
			fmt.Fprintf(rs.log, "port49-inventory: list %s is not approved for %s: %s\n", r.req.Approve.ID, r.who, err)
			return nil, err
		}
		return &res, nil
	case r.req.DryRun:
		res := rs.s.Preview(rs.ctx)
		return &res, nil
	}
	res := rs.s.Sync(rs.ctx, "api")
	return &res, nil
}

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Waiting is a list of waiting changes and removals as the service shows it, for a person to look at before they approve it.
type Waiting struct {
	ID           string        `json:"id"`
	At           time.Time     `json:"at"`
	Held         []HeldChange  `json:"held,omitempty"`
	HeldRemovals []HeldRemoval `json:"held_removals,omitempty"`
	// Sources and RemovalLimit are what the same fields of a result say, so that a list shown before an approval is worded as a dry run
	// words it: which sources port49-inventory.yaml names, and the share that may go without approval.
	Sources      []string `json:"sources,omitempty"`
	RemovalLimit int      `json:"removal_limit,omitempty"`
}

// Devices is the names on the list, sorted, once each.
func (w Waiting) Devices() []string {
	var names []string
	for _, c := range w.Held {
		names = append(names, c.Device)
	}
	for _, r := range w.HeldRemovals {
		names = append(names, r.Device)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// Waiting is the list that waits now (id empty), or the list kept under id; false if there is none. It reads what the last sync left,
// and does not wait for one that runs.
func (s *Syncer) Waiting(id string) (Waiting, bool) {
	st := s.shown.Load()
	if st == nil {
		return Waiting{}, false
	}
	at := st.at(s.Now())
	if id == "" {
		id = at.HeldID
	}
	i := slices.IndexFunc(at.Shown, func(l shownList) bool { return l.ID == id })
	if id == "" || i < 0 {
		return Waiting{}, false
	}
	l := at.Shown[i]
	w := Waiting{ID: l.ID, At: l.At, Held: l.Changes, HeldRemovals: l.Removals, Sources: s.names(), RemovalLimit: s.MaxRemovedPercent}
	s.spentMu.Lock()
	spent := maps.Clone(s.spent[l.ID])
	s.spentMu.Unlock()
	if len(spent) > 0 {
		w.Held = slices.DeleteFunc(slices.Clone(w.Held), func(c HeldChange) bool { return spent[c.Device] })
		w.HeldRemovals = slices.DeleteFunc(slices.Clone(w.HeldRemovals), func(r HeldRemoval) bool { return spent[r.Device] })
	}
	return w, true
}

// CheckApproval is Approve's refusals, before it starts: an ID that is not kept, a device that is not on the list, more removals than
// one list may name, and a count other than the devices the person was shown. It reads the list that was shown, so it does not wait
// for a sync.
func (s *Syncer) CheckApproval(a Approval) error {
	w, _ := s.Waiting(a.ID)
	return CheckApprovalOn(w, a)
}

// CheckApprovalOn is CheckApproval against the list w, which is the zero value where the service has none under the ID: the broker
// asks it of the list that the service shows before it asks for a touch, and the service asks it again when the run starts.
func CheckApprovalOn(w Waiting, a Approval) error {
	if w.ID == "" || w.ID != a.ID {
		return ErrUnknownChange
	}
	all := w.Devices()
	for _, d := range a.Devices {
		if !slices.Contains(all, d) {
			return ErrNotOnList
		}
	}
	shown := all
	if len(a.Devices) > 0 {
		shown = slices.Compact(slices.Sorted(slices.Values(a.Devices)))
	}
	removals := 0
	for _, r := range w.HeldRemovals {
		if len(a.Devices) == 0 || slices.Contains(a.Devices, r.Device) {
			removals++
		}
	}
	switch {
	case removals > bundle.MaxRemovals:
		return ErrTooManyToApprove
	case a.Count != len(shown):
		return ErrWrongCount
	}
	return nil
}
