package port49d

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/printsafe"
	"github.com/blanketfish/port49/internal/store"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// bundleStore is what keepBundle reads and writes (etcd.Store).
type bundleStore interface {
	PutBundle(ctx context.Context, who, bundle string, ttl time.Duration) error
	DeleteBundle(ctx context.Context, who string) error
	Bundles(ctx context.Context) ([]etcdstore.BundleRecord, error)
	Holder(ctx context.Context) (string, bool, error)
}

// keepBundle records the bundle this replica serves, leased for ttl and
// renewed every third of it and at every swap, and gauges whether it is
// the runner's (plan 7e, Ruling 8; pre-flight I3): each replica reads its
// own policy_file, and propagation can skew them past any settle
// window. A mismatch is said once per pair of bundles. A store that does
// not answer leaves the gauge as it was: the record lapses on its own.
// readKeys is the round's last read, in what is left of its time
// (keyWatch.read).
func keepBundle(ctx context.Context, raw bundleStore, who string, live *policy.Live, ttl time.Duration,
	swapped <-chan struct{}, m *metrics.Metrics, out io.Writer, readKeys func(context.Context)) {
	t := time.NewTicker(ttl / 3)
	defer t.Stop()
	said := ""
	for {
		mine := live.Load().Bundle
		rctx, cancel := context.WithTimeout(ctx, ttl/3)
		_ = raw.PutBundle(rctx, who, mine, ttl)
		recs, err := raw.Bundles(rctx)
		holder, held, herr := raw.Holder(rctx)
		readKeys(rctx)
		cancel()
		if err == nil && herr == nil && held {
			theirs, match := mine, true
			for _, r := range recs {
				if r.Who == holder {
					theirs, match = r.Bundle, r.Bundle == mine
				}
			}
			m.PolicyBundleMatchesRunner.Set(b2f(match))
			if pair := mine + " " + theirs; !match && pair != said {
				fmt.Fprintf(out, "port49-broker: policy: this replica serves bundle %s and the runner (%s) serves "+
					"bundle %s; set the same policy_file content and policy_watch_interval on every "+
					"replica\n", mine, lineHolder(holder), lineBundle(theirs))
				said = pair
			} else if match {
				said = ""
			}
		}
		select {
		case <-ctx.Done():
			// A replica that stops mints nothing more: its record goes with it,
			// so a takeover right after a rollout judges the replicas that serve.
			// One that dies leaves its record to lapse (ExpiresAt).
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			_ = raw.DeleteBundle(dctx, who)
			cancel()
			return
		case <-t.C:
		case <-swapped:
		}
	}
}

// startRecorder is what a replica's start records through (etcd.Store):
// its bundle's record and, when that is not the bundle last judged, the
// mark on meta/judged.
type startRecorder interface {
	PutBundle(ctx context.Context, who, bundle string, ttl time.Duration) error
	JudgeInDoubt(ctx context.Context, unless string) (bundle string, marked bool, err error)
}

// recordStart is recordAtStart, swapped in tests to hold a start there.
var recordStart = recordAtStart

// recordAtStart is what a replica records before it serves anything that
// mints: its first bundle record (firstBundle; Task 15a review M-1), then,
// when meta/judged names another bundle, the record marked in doubt
// (flagSkew; re-review 1, I-2), so a replica that stops before the
// runner's watch looks still has the next takeover purge. The record lands
// first: a runner's PutJudgedSince that read the records before it is
// refused, and one that read them after it declines.
func recordAtStart(ctx context.Context, st startRecorder, who, bundle string, ttl, call, wait time.Duration,
	out io.Writer) error {
	if err := firstBundle(ctx, st, who, bundle, ttl, call, wait, out); err != nil {
		return err
	}
	return untilLanded(ctx, fmt.Sprintf("marking the bundle last judged in doubt against this replica's (%s)",
		bundle), call, wait, out, func(ctx context.Context) error { return flagSkew(ctx, st, bundle, out) })
}

// firstBundle records the bundle this replica serves before it serves
// anything that mints (Task 15a review M-1): the runner judges meta/judged
// against the replicas' records, so a replica it cannot see mints nothing.
func firstBundle(ctx context.Context, raw startRecorder, who, bundle string, ttl, call, wait time.Duration,
	out io.Writer) error {
	return untilLanded(ctx, fmt.Sprintf("recording the bundle this replica serves (%s)", bundle), call, wait, out,
		func(ctx context.Context) error { return raw.PutBundle(ctx, who, bundle, ttl) })
}

// landSleep is untilLanded's wait, swapped in tests.
var landSleep = sleepCtx

// landFirst is the wait after a first miss: one slow write costs a second.
// Each miss after it doubles the wait, up to untilLanded's wait, so many
// replicas do not ask a store that is down every second.
const landFirst = time.Second

// untilLanded runs f, each try bounded by call, until it lands or ctx
// ends: one the store did not answer, or that is one of also, is tried
// again after landFirst, then after twice as long, up to wait (each 20% either way,
// so replicas that missed together do not ask together), each
// distinct error said once as what. Any other error ends it.
func untilLanded(ctx context.Context, what string, call, wait time.Duration, out io.Writer,
	f func(ctx context.Context) error, also ...error) error {
	said := ""
	delay := min(landFirst, wait)
	for {
		pctx, cancel := context.WithTimeout(ctx, call)
		err := f(pctx)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		retry := errors.Is(err, store.ErrUnavailable)
		for _, a := range also {
			retry = retry || errors.Is(err, a)
		}
		if !retry {
			return fmt.Errorf("%s: %w", what, err)
		}
		if line := fmt.Sprintf("port49-broker: policy: %s: %v; nothing that mints is served until it lands, "+
			"trying again, at most %s apart", what, err, wait); line != said {
			fmt.Fprintln(out, line)
			said = line
		}
		if !landSleep(ctx, jittered(delay, rand.Float64())) {
			return ctx.Err()
		}
		delay = min(delay*2, wait)
	}
}

// skewMarker is flagSkew's shape.
type skewMarker func(ctx context.Context, st startRecorder, bundle string, out io.Writer) error

// markSkew is flagSkew, swapped in tests to hold a swap's mark: while the
// replica runs, so atomically.
var markSkew atomic.Pointer[skewMarker]

func init() {
	f := skewMarker(flagSkew)
	markSkew.Store(&f)
}

// flagSkew marks meta/judged in doubt unless it names bundle, the one this
// replica serves (re-review 1, I-2), and says so when this call marked it.
// The mark is the replica's own: the runner's watch samples the replicas'
// records, and skew that comes and goes between two looks is never seen.
func flagSkew(ctx context.Context, st startRecorder, bundle string, out io.Writer) error {
	judged, marked, err := st.JudgeInDoubt(ctx, bundle)
	if err != nil {
		return err
	}
	if marked {
		fmt.Fprintf(out, "port49-broker: policy: this replica serves bundle %s and the bundle last judged is %s: "+
			"marked it in doubt, so the next takeover purges the unspent tokens\n", bundle, lineBundle(judged))
	}
	return nil
}

// skewGate is a replica's mint gate (broker.Broker.MintGate; Task 15a
// re-review 1, I-2): a mint runs only under the bundle this replica last
// flagged against meta/judged (flagSkew), so a replica that cannot mark
// the bundle last judged in doubt mints nothing under its own. The start
// flags its bundle before anything that mints is served, and the asker
// flags each swap's once its mark lands, the runner's included
// (re-review 2, I-3).
//
// A start's gate (newStartGate) is closed besides until this replica has
// seen a takeover done for the bundle it serves (decision 36, the mint
// gate at a start; L49): the API serves before the runner takes the hold,
// and a takeover that purges would purge every token minted before it.
// Its own runner's takeover opens it (runner.tookOver), and so does
// meta/judged naming the bundle, not in doubt (openAtJudged): a rolling
// restart is never held. closed, the gauge port49_broker_minting_paused,
// reads 1 while either holds mints; nil sets nothing.
type skewGate struct {
	flagged  atomic.Pointer[string]
	starting atomic.Bool
	mu       sync.Mutex // orders the gauge's writes with the state they follow
	swapping bool
	// purging holds mints while the runner purges a restored store: a token
	// minted in that window would be deleted by the purge (decision 56
	// ruling 2).
	purging bool
	closed  prometheus.Gauge
}

// newStartGate is a start's gate: closed until a takeover is seen done.
func newStartGate(closed prometheus.Gauge) *skewGate {
	g := &skewGate{closed: closed}
	g.starting.Store(true)
	g.gauge()
	return g
}

func (g *skewGate) flag(bundle string) { g.flagged.Store(&bundle) }

func (g *skewGate) allow(pol *policy.Policy) error {
	if g.starting.Load() {
		return fmt.Errorf("no takeover is yet seen done for bundle %s since this replica started", pol.Bundle)
	}
	g.mu.Lock()
	purging := g.purging
	g.mu.Unlock()
	if purging {
		return &broker.MintsHeld{Reason: "the broker is purging the unspent tokens of a restored store"}
	}
	if f := g.flagged.Load(); f != nil && *f == pol.Bundle {
		return nil
	}
	return fmt.Errorf("bundle %s is not yet flagged against the bundle last judged", pol.Bundle)
}

// open ends the start's hold, once, and says why.
func (g *skewGate) open(why string, out io.Writer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.starting.CompareAndSwap(true, false) {
		return
	}
	g.gaugeLocked()
	fmt.Fprintf(out, "port49-broker: policy: mints open: %s\n", why)
}

// purge holds mints while the runner purges a restored store (on), and lets
// them go (off).
func (g *skewGate) purge(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.purging = on
	g.gaugeLocked()
}

// opened reports whether the start's hold is over.
func (g *skewGate) opened() bool { return !g.starting.Load() }

// swap is flagSwap's wait for its mark: on while it waits.
func (g *skewGate) swap(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.swapping = on
	g.gaugeLocked()
}

func (g *skewGate) gauge() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gaugeLocked()
}

func (g *skewGate) gaugeLocked() {
	if g.closed != nil {
		g.closed.Set(b2f(g.starting.Load() || g.swapping || g.purging))
	}
}

// startGateEvery is how often a start's gate reads meta/judged
// (openAtJudged) while it is closed.
const startGateEvery = time.Second

// judgedNames reports whether meta/judged names bundle and is not in
// doubt: a takeover is done for it, and the next one purges nothing. A
// read the store did not answer is false: the gate stays closed.
func judgedNames(ctx context.Context, judged judgedReader, bundle string, call time.Duration) (string, bool) {
	rctx, cancel := context.WithTimeout(ctx, call)
	defer cancel()
	rec, ok, err := judged.Judged(rctx)
	switch {
	case err != nil:
		return "could not be read", false
	case !ok:
		return "none recorded", false
	case rec.InDoubt:
		return fmt.Sprintf("bundle %s, in doubt", lineBundle(rec.Bundle)), false
	}
	return "bundle " + lineBundle(rec.Bundle), rec.Bundle == bundle
}

// openAtJudged is the start's gate's half that waits on another runner
// (decision 36): until gate opens or ctx ends, it reads meta/judged at
// once and every every, and opens the gate once it names the bundle live
// serves, not in doubt. runBroker makes one such read itself before the
// API serves, so a rolling restart's first mint is never held. While the
// gate stays closed it says once what the mints wait for.
func openAtJudged(ctx context.Context, judged judgedReader, gate *skewGate, live *policy.Live, call,
	every time.Duration, out io.Writer, owes func(context.Context) bool) {
	said := false
	for !gate.opened() {
		bundle := live.Load().Bundle
		rec, named := judgedNames(ctx, judged, bundle, call)
		if named && owes != nil && owes(ctx) {
			rec, named = "a purge of a restored store is owed; only this replica's takeover ends it", false
		}
		if named {
			gate.open(fmt.Sprintf("meta/judged names bundle %s, the one this replica serves", bundle), out)
			return
		}
		if !said {
			fmt.Fprintf(out, "port49-broker: policy: mints wait for a takeover to judge bundle %s (meta/judged: %s): "+
				"until this replica's runner or another's is done, POST /v1/token answers 503 store_unavailable, "+
				"which is this start gate and not a store fault: port49 workload retries it, and port49 token "+
				"(through the agent) exits saying to retry in 5s\n", bundle, rec)
			said = true
		}
		if !sleepCtx(ctx, every) {
			return
		}
	}
}

// flagSwap is the asker's half of every swap to bundle, the runner's too
// (re-review 1, I-2; re-review 2, I-3): it marks meta/judged in doubt when
// it names another bundle (markSkew), after recording bundle for this
// replica, and only then opens gate to mints
// under bundle. A mark the store did not answer, or refused (a role
// edited, then fixed), is tried again every wait until it lands or ctx
// ends (re-review 2, M-8): a replica that cannot flag its skew mints
// nothing under it (broker.Broker.MintGate). The gate's gauge,
// port49_broker_minting_paused, reads 1 while it waits (re-review 3,
// I-4); readiness never shows it, a store fault being an alarm (design
// §12).
func flagSwap(ctx context.Context, st startRecorder, gate *skewGate, who, bundle string, ttl, call, wait time.Duration,
	out io.Writer) {
	gate.swap(true)
	// The record lands first, as the start's does (recordAtStart): a runner
	// whose PutJudgedSince read the records before it is refused, and one
	// that read after it declines. Marked first, a runner could clear the
	// mark with this replica's record still on the old bundle (final review
	// 7e-2 M-1).
	if firstBundle(ctx, st, who, bundle, ttl, call, wait, out) != nil {
		return
	}
	if untilLanded(ctx, fmt.Sprintf("marking the bundle last judged in doubt against this replica's (%s)",
		bundle), call, wait, out, func(ctx context.Context) error { return (*markSkew.Load())(ctx, st, bundle, out) },
		store.ErrRefused) == nil {
		gate.flag(bundle)
		gate.swap(false)
	}
}

// lineBundle is a bundle a store record names, as a line may echo it:
// whoever can write meta/ writes it (lineHolder).
func lineBundle(b string) string { return printsafe.Line(b, 100) }

// owedFullPassAt is when the runner owes a full context pass after it last
// saw a replica serve another bundle: every token that replica could have
// minted under it has expired by then, so the pass reaches every context
// one of them made (pre-flight I3).
func owedFullPassAt(lastMismatch time.Time) time.Time { return lastMismatch.Add(policy.MaxTokenTTL) }

// judgedBundleReader reads meta/judged_bundle (etcd.Store): the name of the
// bundle last judged, which is all port49d's role may read of meta/judged.
type judgedBundleReader interface {
	JudgedBundle(ctx context.Context) (bundle string, ok bool, err error)
}

// keepDaemonBundle is port49d's half (re-check R5): its own policy file
// decides admission, quarantine and redaction, and can differ from the
// brokers'. Its role cannot write meta/, so it records nothing; it reads
// the bundle the runner last judged (meta/judged_bundle) every every, gauges
// whether its own is that one, and says a mismatch once per pair. Right
// after a rollout the record lags until the runner's settle pass, so a 0
// then is expected for that long. With no record nothing is known to
// differ: it gauges 1 and says nothing. A store that does not answer
// leaves the gauge as it was.
func keepDaemonBundle(ctx context.Context, judged judgedBundleReader, live *policy.Live, every time.Duration,
	m *metrics.Metrics, out io.Writer) {
	t := time.NewTicker(every)
	defer t.Stop()
	said := ""
	for {
		mine := live.Load().Bundle
		rctx, cancel := context.WithTimeout(ctx, every)
		theirs, ok, err := judged.JudgedBundle(rctx)
		cancel()
		if err == nil {
			match := !ok || theirs == mine
			m.PolicyBundleMatchesRunner.Set(b2f(match))
			if pair := mine + " " + theirs; !match && pair != said {
				fmt.Fprintf(out, "port49d: policy: this port49d serves bundle %s and the bundle last judged by "+
					"the runner is %s; set the same policy_file on port49d as on every port49-broker\n", mine, lineBundle(theirs))
				said = pair
			} else if match {
				said = ""
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
