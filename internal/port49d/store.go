package port49d

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/broker"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/keyfile"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/store"
	"github.com/blanketfish/port49/internal/store/crypt"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/guard"
	"github.com/blanketfish/port49/internal/store/memory"
	"github.com/blanketfish/port49/internal/store/placement"
)

// holderShape is the holder a port49-broker writes under meta/hold
// (runner), or a 7d port49d wrote.
var holderShape = regexp.MustCompile(`^port49(d|-broker) on [A-Za-z0-9._-]{0,253} \(pid [0-9]{1,10}, since [0-9TZ:+.-]{1,40}\)$`)

// lineHolder is meta/holder as a line may echo it: quoted and cut to 200
// bytes in the shape port49-broker writes, "?" otherwise. Whoever can
// write meta/ writes it, and a line must not carry its newlines or a
// megabyte of it (final review 7d-2 m-1).
func lineHolder(holder string) string {
	if !holderShape.MatchString(holder) {
		return "?"
	}
	if len(holder) > 200 {
		holder = holder[:200]
	}
	return fmt.Sprintf("%q", holder)
}

// directoryCache is the process's hold on the directory store's marks
// (plan 11a, R19), kept across a store gone as the ledger is: whether
// they were ever loaded, so a run after a store gone serves from them,
// and how fresh they are.
type directoryCache struct {
	loaded atomic.Bool
	fresh  *store.Freshness
	// fatal carries a fault found when the directory opened after a
	// snapshot start (N2): runOnce returns it, so port49d exits 1 saying it.
	fatal chan error
}

// stores is what port49d's components read and write through (plan 7d):
// on etcd the daemon's alone, its identity, guard and sealing layer, the
// broker being port49-broker (plan 7e); on memory one store for the daemon
// and the in-process broker.
type stores struct {
	// broker is the in-process broker's, the daemon's own on memory; nil
	// on etcd.
	daemon, broker store.Store
	// author is what command and session authorization read through: the
	// daemon's store, behind a context cache when
	// etcd.context_cache.ttl is set (plan 7f; design §12).
	author store.Store
	// etcd is the daemon's raw backend on etcd. Nil on memory.
	etcd *etcdstore.Store
	// keyUse is where port49d reports which key version each device used: the
	// raw etcd store, or the memory store.
	keyUse store.KeyUses
	// judged is etcd as meta/judged_bundle's reader, for keepDaemonBundle
	// (re-check R5): the daemon's role reads that key, not meta/judged. Nil
	// on memory.
	judged     judgedBundleReader
	persistent bool
	// dir is the directory store's raw handle (the session store's own in a
	// shared store; nil on memory), and fresh the marks' freshness: what
	// port49d store-status reads (plan 11a).
	dir   *dirHandle
	fresh *store.Freshness
	// follow keeps the ledger following the store's contexts, and the
	// marks, until its ctx ends (crypt.FollowContexts, store.FollowMarks).
	// runOnce runs it as soon as the stores are open, and joins it before
	// close. Nil on memory, where every write is this process's own.
	follow func(ctx context.Context)
	// health is the store health check (plan 7f; decision 37): runOnce
	// waits on its passes before binding TACACS+ in a run after a store
	// gone, and runs its watch from the bind, which ends the run on
	// close_after failures in a row. Nil on memory.
	health *health
	// writes is the write probe on the session store (decision 35; issue
	// #227): runOnce waits on its accepted probes before binding in a run
	// after a close for writes, and runs its watch from the bind. Nil on
	// memory.
	writes *writeWatch
	close  func()
}

// storeGone ends one run of port49d on etcd (Ruling 11; pre-flight I10,
// I19): a pool's store has failed or refused every call for hold_ttl. run
// then starts the next, which waits for the store with every listener
// closed, as at a start.
type storeGone struct{ why string }

func (g *storeGone) Error() string { return "store: " + g.why }

// storeFault is a store configuration port49d cannot start on: an expired
// or wrong certificate, a CA that does not verify, a key file keyfile
// refuses, roles not in force. Waiting does not mend it, unlike
// store.ErrUnavailable. A cold start exits on it; a start after a store
// gone says it and tries again, re-reading the files, so a renewed
// certificate or applied roles are picked up (Ruling 12; pre-flight I9,
// M33).
type storeFault struct{ err error }

func (f *storeFault) Error() string { return f.err.Error() }
func (f *storeFault) Unwrap() error { return f.err }

// openStores builds the stores cfg names, each sealing layer on ledger,
// the process's one (decision 35; Ruling T12-b). On etcd it waits for the
// store with every listener still closed (none is bound yet): up to
// start_timeout on a cold start (0 is for as long as it takes), and with
// no deadline when again says this run follows a store gone; then it is
// openDaemon's, on the daemon's identity alone: the broker, the hold and
// the ledger record are port49-broker's (plan 7e). gone is how the guard
// ends the run. It says each step on out. authMarks, the process's, is
// loaded from the store (the directory store, in a split), and dc is the
// process's hold on it.
func openStores(ctx context.Context, cfg config.Config, keys crypt.Keys, m *metrics.Metrics, out io.Writer,
	rd *readiness, again bool, gone func(error), ledger *crypt.Ledger, alarm *keyAlarm,
	authMarks *store.Marks, dc *directoryCache, ws *writeState) (stores, error) {
	// One sayer for every layer, so a key is said once, not once per layer
	// (pre-flight M44).
	say := crypt.OnUnopenable(unopenableSayer("port49d", keys, out, time.Now))
	if cfg.Stores.Session.Backend != config.BackendEtcd {
		// The memory store is new and empty: every record in it is sealed
		// above its base (crypt.Ledger).
		mem := memory.New(time.Now)
		ledger.SetBase(mem.Seen() + 1)
		st := crypt.Wrap(mem, keys, m.CryptOpenFailures, crypt.WithLedger(ledger), say)
		return stores{daemon: st, broker: st, author: st, keyUse: mem, close: func() {}}, nil
	}
	ledger.Fence().OnTimeout(m.StoreFenceTimeouts.Inc)
	// A run after a store gone shows the alarm a run before raised from
	// its first scrape: the wait below is the outage, and a gauge at 0
	// through it would resolve the alert (keyAlarm; re-review I-3).
	alarm.gauge(m)
	rd.set(readyStore)
	if line := ws.readyLine(); line != "" {
		rd.set(line) // closed for writes by the run before: /readyz goes on saying why
	}
	// A store that answers reads and takes no write is said as that, on
	// /readyz too, and the listeners then open only after the write probes.
	refused := func(wr *writesRefused) {
		ws.keepClosed(wr.cause, wr.timeout)
		rd.set(ws.readyLine())
	}
	d, err := waitForStore(ctx, cfg, sessionRef(cfg), m, out, again, "the listeners stay closed", refused)
	if err != nil {
		return stores{}, err
	}
	return openDaemon(ctx, cfg, keys, m, out, again, gone, ledger, alarm, authMarks, dc, d, say, ws)
}

// The wait for the store (waitForStore, and the start's reads after it) lets
// storeAttemptEvery pass between attempts for the first storeFastAttempts,
// then doubles to storeAttemptMax, each wait with storeJitter either way. After
// a store gone the listeners reopen through these attempts, so they open up to
// a second (1.2 with the jitter) after etcd answers during the first ten, then
// after open_after passes; a re-election is over within them. An attempt is a
// TLS probe, two clients dialling every member, and a read (about seven
// handshakes against members that are up without a leader), so a fleet in an
// hours-long outage backs off to one in ten seconds, spread by the jitter, and
// an outage is said once, again when it changes and every ten minutes (outageSayer).
const (
	storeAttemptEvery = time.Second
	storeFastAttempts = 10
	storeAttemptMax   = 10 * time.Second
	storeJitter       = 0.2
	storeScheduleText = "an attempt every second at first, backing off to every 10s"
)

// storeWaitAfter is the wait, before jitter, after the failed-th failed
// attempt (1 is the first) at base: base for the first storeFastAttempts,
// then doubling, to ten times base.
func storeWaitAfter(base time.Duration, failed int) time.Duration {
	limit := storeAttemptMax / storeAttemptEvery * base
	d := base
	for i := storeFastAttempts; i < failed && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}

// jittered spreads d by storeJitter either way, by r in [0, 1): from
// (1-storeJitter)d, never 0, to just under (1+storeJitter)d.
func jittered(d time.Duration, r float64) time.Duration {
	return time.Duration(float64(d) * (1 - storeJitter + 2*storeJitter*r))
}

// outageRemindEvery is how often a sayer repeats an outage that has not
// changed, so that the newest line after hours shows port49d alive and trying.
const outageRemindEvery = 10 * time.Minute

// outageSayer prints an outage's line once, again only when it changes, and
// again every outageRemindEvery as "; still waiting since <time>, N attempts",
// so a wait of hours at storeAttemptEvery is a line, not thousands. Its lines
// carry nothing that varies between attempts. now is the clock (time.Now when
// nil).
type outageSayer struct {
	now      func() time.Time
	last     string
	since    time.Time
	said     time.Time
	attempts int
}

func (o *outageSayer) say(out io.Writer, line string) {
	now := time.Now
	if o.now != nil {
		now = o.now
	}
	t := now()
	switch {
	case line != o.last:
		o.last, o.since, o.said, o.attempts = line, t, t, 1
		fmt.Fprintln(out, line)
	default:
		o.attempts++
		if t.Sub(o.said) >= outageRemindEvery {
			o.said = t
			fmt.Fprintf(out, "%s; still waiting since %s, %d attempts\n", line, o.since.UTC().Format(time.RFC3339), o.attempts)
		}
	}
}

// storeWait is what awaitStore needs to say about the store it waits for.
type storeWait struct {
	every        time.Duration                        // between attempts
	again        bool                                 // a run after a store gone: no deadline, a fault is tried again
	startTimeout time.Duration                        // a cold start's bound; 0 is for as long as it takes
	proc, what   string                               // "port49d", "stores.session"
	eps, at      string                               // the endpoints, joined; the config block ("stores.session.etcd")
	closed       string                               // what stays shut meanwhile
	rnd          func() float64                       // jitter's source in [0, 1); math/rand/v2 when nil
	after        func(time.Duration) <-chan time.Time // the wait; time.After when nil
	now          func() time.Time                     // the clock; time.Now when nil
	// refused is told each attempt that found the store answering reads and
	// taking no write; nil tells no one.
	refused func(*writesRefused)
}

func (w storeWait) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// wait is the channel that fires after the failed-th failed attempt's wait,
// cut to limit when that is more than 0: a cold start's wait ends at its
// deadline, not after it.
func (w storeWait) wait(failed int, limit time.Duration) <-chan time.Time {
	r := rand.Float64
	if w.rnd != nil {
		r = w.rnd
	}
	d := jittered(storeWaitAfter(w.every, failed), r())
	if limit > 0 && d > limit {
		d = limit
	}
	if w.after != nil {
		return w.after(d)
	}
	return time.After(d)
}

// waitForStore is a start's wait for etcd (pre-flight I9, I13, M33), on
// the identity cfg's role names (attempt): the feeds' series made first,
// then an attempt every storeAttemptEvery, each outage said once with what
// stays shut meanwhile (closed) and again if it changes, up to
// start_timeout on a cold start and with no deadline when again. A
// configuration fault ends a cold start, named; after a store gone it is
// said and tried again, re-reading the files.
func waitForStore(ctx context.Context, cfg config.Config, ref storeRef, m *metrics.Metrics, out io.Writer, again bool,
	closed string, refused func(*writesRefused)) (*etcdstore.Store, error) {
	e := ref.cfg.Etcd
	// Both feeds read down from here until each first runs, so an alert on
	// port49_store_feed_up == 0 fires through a wait for the store or a
	// marks load still retrying, not on an absent series; and each rescan
	// counter is there at 0, so the first rescan is an increase (final
	// review 7e-1 M-3).
	if !ref.dir {
		for _, feed := range []string{"contexts", "revocations"} {
			m.StoreFeedUp.WithLabelValues(feed).Set(0)
			m.StoreFeedRescans.WithLabelValues(feed)
		}
		if !cfg.Stores.Shared && cfg.Role == config.RoleBroker {
			// A split broker also follows the pins and the logouts: down from
			// here, so an alert sees one stuck before its feed first runs.
			m.StoreFeedUp.WithLabelValues("directory_entries").Set(0)
			m.StoreFeedUp.WithLabelValues("logouts").Set(0)
		}
	}
	w := storeWait{every: storeAttemptEvery, again: again, startTimeout: e.StartTimeout, proc: procOf(cfg),
		what: ref.what(), eps: strings.Join(e.Endpoints, ", "), at: ref.at + ".etcd", closed: closed, refused: refused}
	s, err := awaitStore(ctx, func() (*etcdstore.Store, error) { return attempt(ctx, cfg, ref, m, out, true) }, w, out)
	if err == nil {
		sayUnenforced(out, cfg, ref)
		hookBrokerWrites(ctx, cfg, out, s, ref)
	}
	return s, err
}

// awaitStore runs try until it opens the store, saying each outage once.
func awaitStore(ctx context.Context, try func() (*etcdstore.Store, error), w storeWait, out io.Writer) (*etcdstore.Store, error) {
	var deadline time.Time
	if !w.again && w.startTimeout > 0 {
		deadline = w.clock().Add(w.startTimeout)
	}
	var said outageSayer
	for failed := 1; ; failed++ {
		s, err := try()
		if err == nil {
			return s, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var fault *storeFault
		var wr *writesRefused
		var br *brokerRefused
		switch {
		case errors.As(err, &fault) && !w.again:
			return nil, err // the operator's to fix; named, exit 1
		case errors.As(err, &fault):
			said.say(out, fmt.Sprintf("%s: %v; %s; trying again (%s)", w.proc, err, w.closed, storeScheduleText))
		case !deadline.IsZero() && !w.clock().Before(deadline) && errors.As(err, &wr):
			return nil, fmt.Errorf("%s: %s %s is not starting: it waited %s.start_timeout (%v). %s", w.what,
				wr.cause.what(wr.timeout), w.proc, w.at, w.startTimeout, wr.cause.steps())
		case errors.As(err, &wr):
			// etcd answers and takes no write: said as that, never as etcd
			// not answering (issue #227).
			if w.refused != nil {
				w.refused(wr)
			}
			wait := "until etcd takes writes"
			if !deadline.IsZero() {
				wait = fmt.Sprintf("for up to %v", w.startTimeout)
			}
			said.say(out, fmt.Sprintf("%s: %s: %s %s Trying again %s (%s). %s", w.proc, w.what,
				wr.cause.what(wr.timeout), writesStayClosed, wait, storeScheduleText, wr.cause.steps()))
		case errors.As(err, &br) && !deadline.IsZero() && !w.clock().Before(deadline):
			return nil, fmt.Errorf("%s: %s: %s %s is not starting: it waited %s.start_timeout (%v)", w.proc, w.what,
				br.text, w.proc, w.at, w.startTimeout)
		case errors.As(err, &br):
			wait := "until etcd takes writes"
			if !deadline.IsZero() {
				wait = fmt.Sprintf("for up to %v", w.startTimeout)
			}
			said.say(out, fmt.Sprintf("%s: %s: %s Trying again %s (%s).", w.proc, w.what, br.text, wait, storeScheduleText))
		case !deadline.IsZero() && !w.clock().Before(deadline):
			return nil, fmt.Errorf("%s: etcd at %s did not answer within %s.start_timeout (%v); not "+
				"starting. Check that etcd is running and that this host can reach it", w.what, w.eps, w.at,
				w.startTimeout)
		default:
			wait := "until it answers"
			if !deadline.IsZero() {
				wait = fmt.Sprintf("up to %v", w.startTimeout)
			}
			said.say(out, fmt.Sprintf("%s: %s: etcd at %s not answering (%v); %s; waiting %s, %s",
				w.proc, w.what, w.eps, err, w.closed, wait, storeScheduleText))
		}
		var limit time.Duration
		if !deadline.IsZero() {
			limit = max(deadline.Sub(w.clock()), time.Nanosecond)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-w.wait(failed, limit):
		}
	}
}

// sayUnenforced is the line a store opened with unenforced roles says.
func sayUnenforced(out io.Writer, cfg config.Config, ref storeRef) {
	if ref.cfg.Etcd.Roles == config.RolesUnenforced {
		fmt.Fprintf(out, "%s: %s.etcd.roles: unenforced: port49d and the broker are not separated "+
			"on etcd; a stolen port49d key can undo revocations\n", procOf(cfg), ref.at)
	}
}

// procOf names the process cfg was loaded for, as its lines begin.
func procOf(cfg config.Config) string {
	if cfg.Role == config.RoleBroker {
		return "port49-broker"
	}
	return "port49d"
}

// openDaemon is openStores's etcd branch for port49d with no broker in
// the process (plan 7e, Ruling 11), once d, the daemon's identity, answers.
// There is no hold: any number of port49d serve one keyspace. With the
// listeners still closed it reads the seal keys and warns, writing
// nothing; loads the ledger and the marks, the process's authMarks, each
// at one revision the feeds then follow from; and on a run after a store
// gone first keeps every mark it enforced that the store lost while it was
// dark (keepLost; pre-flight 7e-2 P-1). Each read is bounded, and an outage
// is said and tried again on the store wait's schedule (storeScheduleText). The ledger record is the runner's to
// keep, and the sweep is the broker's.
func openDaemon(ctx context.Context, cfg config.Config, keys crypt.Keys, m *metrics.Metrics, out io.Writer,
	again bool, gone func(error), ledger *crypt.Ledger, alarm *keyAlarm, authMarks *store.Marks,
	dc *directoryCache, d *etcdstore.Store, say crypt.Option, ws *writeState) (stores, error) {
	e := cfg.Stores.Session.Etcd
	// retry runs f until it returns anything but an outage (or one of
	// also), saying each outage once (and again if it changes) and trying
	// again every storeAttemptEvery with the listeners closed. ctx's end
	// ends it.
	retry := func(f func() error, also ...error) error {
		var said outageSayer
		w := storeWait{every: storeAttemptEvery}
		for failed := 1; ; failed++ {
			err := f()
			if err == nil || ctx.Err() != nil {
				return err
			}
			wait := errors.Is(err, store.ErrUnavailable)
			for _, a := range also {
				wait = wait || errors.Is(err, a)
			}
			if !wait {
				return err
			}
			said.say(out, fmt.Sprintf("port49d: %v; the listeners stay closed; trying again (%s)", err, storeScheduleText))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-w.wait(failed, 0):
			}
		}
	}
	dir := &dirHandle{}
	var kept *keptMarks // port49d's own copy of the marks, on its disk; nil with one etcd
	if !cfg.Stores.Shared {
		kept = &keptMarks{path: keptMarksPath(cfg.Accounting.SpoolPath), prefix: cfg.Stores.Directory.Etcd.Prefix, out: out}
	}
	fail := func(err error) (stores, error) {
		d.Close()
		if !cfg.Stores.Shared {
			dir.close()
		}
		if ctx.Err() != nil {
			return stores{}, ctx.Err()
		}
		return stores{}, err
	}
	// meta/ is the broker's to write: the daemon reads the last start's key
	// ids and warns, and the runner records them (Task 15).
	if err := retry(func() error { return checkSealKeys(ctx, d, keys, m, out, 4*e.CallTimeout, alarm, false) }); err != nil {
		return fail(err)
	}
	// The ledger (plan 7e, Rulings 3, 4), as openStores reads it with a
	// broker: the record's marks, then every live context at one revision,
	// on the daemon's raw store. A refused read of the record is roles
	// applied before plan 7e, which waiting does not mend: a store fault
	// (pre-flight M17).
	var rev uint64
	if err := retry(func() error {
		lctx, cancel := context.WithTimeout(ctx, e.BulkTimeout)
		defer cancel()
		var known, recorded int
		var err error
		rev, known, recorded, err = crypt.LoadLedger(lctx, d, d, keys, ledger)
		if err != nil {
			return fmt.Errorf("store: reading the live contexts for the ledger: %w", err)
		}
		fmt.Fprintf(out, "port49d: ledger: %d context key(s) known (%d from the ledger record); following the "+
			"store from revision %d\n", known, recorded, rev)
		return nil
	}, store.ErrCompacted); err != nil {
		if errors.Is(err, store.ErrRefused) {
			err = &storeFault{errors.New("store: port49d's etcd user may not read lw/, where port49 records the " +
				"newest version of each session: run `port49d store-roles`, apply the commands it prints as etcd's root, " +
				"then start port49d again")}
		}
		return fail(err)
	}
	// The restore floor's read (final review 7e-2 M-7): a role without it
	// leaves the floor unable to judge, and every redemption is held. A refusal is
	// roles applied by 7e-1's output or by hand, which waiting does not
	// mend: a store fault.
	if err := retry(func() error { _, err := d.RestoreRead(ctx); return err }); err != nil {
		if errors.Is(err, store.ErrRefused) {
			err = &storeFault{errors.New("store: port49d's etcd user may not read meta/witness, which shows " +
				"whether etcd was restored from a backup: run `port49d store-roles`, apply the commands it prints as " +
				"etcd's root, then start port49d again")}
		}
		return fail(err)
	}
	// The marks are the process's, kept across a store gone as the ledger
	// is (Ruling 11): a run after one first keeps every mark the store lost
	// while this port49d was dark, which the load would lift otherwise, at
	// each attempt (loadDaemonMarks). In a split they are the directory
	// store's.
	sayKept := keptSayer(out, "as it starts again after a store gone")
	var markRev uint64
	loadFrom := func(feed store.MarkFeed, bound time.Duration) error {
		return retry(func() error {
			var err error
			markRev, err = loadDaemonMarks(ctx, feed, authMarks, again, bound, sayKept)
			return err
		})
	}
	switch {
	case cfg.Stores.Shared:
		dir.set(d)
		if err := loadFrom(d, e.BulkTimeout); err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "port49d: store: %d revocation(s) in force from the store\n", authMarks.Len())
	case !dc.loaded.Load():
		// No marks yet. The directory is tried once; when it does not answer,
		// the region's snapshots serve (R19), else the listeners stay closed
		// until it answers, up to its start_timeout on a cold start. Its role
		// check ran in attempt: the daemon's read is confined to the marks and
		// the key window.
		de := cfg.Stores.Directory.Etcd
		dd, err := attempt(ctx, cfg, directoryRef(cfg), m, out, true)
		switch {
		case err == nil:
			sayUnenforced(out, cfg, directoryRef(cfg))
		case errors.Is(err, store.ErrUnavailable):
			ceiling := snapshotCeiling(cfg)
			snap, ok, serr := loadSnapshots(ctx, d, keys, false, ceiling, 4*e.CallTimeout, out, "port49d")
			if serr == nil && ok {
				kept.add(&snap, ceiling)
				if err := loadFrom(snapFeed{snap}, e.BulkTimeout); err != nil {
					return fail(err)
				}
				markRev = 0 // the follow loads the directory afresh once it opens (N5)
				dc.fresh.Seed(snap.confirmed)
				fmt.Fprintln(out, snapshotLine("port49d", snap, ceiling, "the listeners close", err))
				break
			}
			fmt.Fprintln(out, noSnapshotLine("port49d", directoryRef(cfg), err, serr, ceiling))
			if dd, err = waitForStore(ctx, cfg, directoryRef(cfg), m, out, again, "the listeners stay closed", nil); err != nil {
				return fail(err)
			}
		default:
			return fail(err)
		}
		if dd != nil {
			// A held run (a run after a store gone) runs the same checks when it
			// opens the directory late (openDirectoryLater).
			if err := retry(func() error { return checkTwoStores(ctx, cfg, d, dd, 4*de.CallTimeout) }); err != nil {
				dd.Close()
				return fail(err)
			}
			if err := retry(func() error {
				return checkDirectoryKeys(ctx, "port49d", dd, directoryRef(cfg), keys, out, 4*de.CallTimeout, false)
			}); err != nil {
				dd.Close()
				return fail(err)
			}
			dir.set(dd)
			if err := loadFrom(dd, de.BulkTimeout); err != nil {
				return fail(err)
			}
			fmt.Fprintf(out, "port49d: store: %d revocation(s) in force from the directory store\n", authMarks.Len())
		}
	default:
		// A run after a store gone holds its marks: it serves from them, and
		// the follow below opens the directory and loads when it answers (R19).
		fmt.Fprintf(out, "port49d: directory store: this run serves from the marks it holds (%d) and follows "+
			"the directory store once it answers\n", authMarks.Len())
	}
	dc.loaded.Store(true)
	logf := func(format string, args ...any) { fmt.Fprintf(out, "port49d: "+format+"\n", args...) }
	upOf := func(feed string) func(bool) {
		return func(up bool) { m.StoreFeedUp.WithLabelValues(feed).Set(b2f(up)) }
	}
	// Both feeds follow from the revisions read above, on the daemon's raw
	// store. The marks feed tells no one: there is no broker listener here,
	// and authMarks is what every authorization, enable and replay reads.
	// Its reload keeps what the store lost (daemonReloadHook; Ruling 5).
	dirBulk, dirCall := e.BulkTimeout, e.CallTimeout
	if !cfg.Stores.Shared {
		dirBulk, dirCall = cfg.Stores.Directory.Etcd.BulkTimeout, cfg.Stores.Directory.Etcd.CallTimeout
	}
	follow := func(ctx context.Context) {
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			crypt.FollowContexts(ctx, d, d, keys, ledger, rev, upOf("contexts"),
				func() { m.StoreFeedRescans.WithLabelValues("contexts").Inc() }, logf)
		}()
		snapStart := dc.fresh.Snapshot()
		if snapStart {
			wg.Add(1)
			go func() { defer wg.Done(); watchCeiling(ctx, dc, snapshotCeiling(cfg), gone, out) }()
		}
		if !cfg.Stores.Shared {
			wg.Add(1)
			go func() { defer wg.Done(); kept.keep(ctx, dc.fresh, authMarks.All) }()
			wg.Add(1)
			go func() {
				defer wg.Done()
				keepSnapshot(ctx, d, dir, dc.fresh, keys, writerName("port49d"), snapshotCeiling(cfg),
					4*cfg.Stores.Directory.Etcd.CallTimeout, authMarks.All, nil, out, "port49d") // a marks record alone: no broker record (N4)
			}()
		}
		go func() {
			defer wg.Done()
			if dir.get() == nil {
				bound := 4 * cfg.Stores.Directory.Etcd.CallTimeout
				// A fault the checks find after a snapshot start ends the process
				// (N2): a store gone would open the listeners on the held marks and
				// fail again. A held run keeps serving and retries, as it said.
				check := func(s *etcdstore.Store) error {
					err := checkTwoStores(ctx, cfg, d, s, bound)
					if err == nil {
						err = checkDirectoryKeys(ctx, "port49d", s, directoryRef(cfg), keys, out, bound, false)
					}
					if err != nil && !snapStart && !errors.Is(err, store.ErrUnavailable) {
						return &keepServing{err}
					}
					return err
				}
				if err := openDirectoryLater(ctx, cfg, m, out, dir, "port49d", check); err != nil {
					if ctx.Err() == nil {
						select {
						case dc.fatal <- err:
						default:
						}
					}
					return
				}
			}
			feed := dir.get()
			store.FollowMarks(ctx, feed, authMarks, markRev, nil,
				func(up bool) { upOf("revocations")(up); dc.fresh.FeedUp(up) },
				daemonReloadHook(ctx, feed, authMarks, m.StoreFeedRescans.WithLabelValues("revocations"),
					dirBulk, out), logf)
		}()
		go func() { defer wg.Done(); keepFresh(ctx, dir, dc.fresh, dirCall, out, "port49d", cfg.Stores.Shared) }()
		wg.Wait()
	}
	// The daemon's raw store fenced under its guard (crypt.Fenced,
	// pre-flight C1), as openStores builds it with a broker; the health check
	// reads the fenced store below the guard (storeCheck), so it waits for the
	// context feed as a read does and takes no slot and trips no circuit.
	fd := crypt.Fenced(d, ledger)
	gd := guard.WrapRev(fd, guardConfig(procOf(cfg), "port49d", cfg.Stores.SessionPath(), e, m, out, gone))
	h := e.Health
	fmt.Fprintf(out, "port49d: store: health checked every %v; every listener closes after %d consecutive failed "+
		"checks and opens again after %d passes (%s.etcd.health)\n", h.Interval, h.CloseAfter, h.OpenAfter,
		cfg.Stores.SessionPath())
	fmt.Fprintf(out, "port49d: store: a write probe every %v asks etcd whether it still takes writes; every listener "+
		"closes at once when etcd is full or reports corruption, and after %d failed probes in a row otherwise, and "+
		"opens again after %d accepted ones\n", writeProbeEvery, writeCloseAfter, writeOpenAfter)
	// The session store's handle alone: a full directory store returns the
	// same refusal and closes nothing here.
	scope := sessionRef(cfg).scope
	ww := newWriteWatch(func(ctx context.Context) error { return probeWrites(ctx, d, scope) }, e.CallTimeout, ws, out)
	nameRefusedGrants(ww, d, scope, cfg.Stores.Session.Etcd.Roles)
	ww.grants = newGrantCheck(d.NamedGrants, ws, out)
	ww.follow(d)
	closer := gd.(guard.Closer)
	daemon := crypt.Wrap(gd, keys, m.CryptOpenFailures, crypt.WithLedger(ledger), say)
	if !cfg.Stores.Shared {
		de := cfg.Stores.Directory.Etcd
		daemon = placement.Wrap(placement.Config{Session: daemon, Directory: dir, Marks: authMarks,
			CallTimeout: de.CallTimeout, BulkTimeout: de.BulkTimeout})
	}
	authorStore := daemon
	if cc := e.ContextCache; cc.TTL > 0 {
		ss := &staleSayer{out: out, ttl: cc.TTL, key: cfg.Stores.SessionPath() + ".etcd.context_cache.ttl"}
		authorStore = crypt.Cached(daemon, ledger, crypt.CacheConfig{TTL: cc.TTL, Max: cc.MaxEntries,
			IdleTTL: cfg.ContextIdleTTL, Lookups: m.ContextCacheLookups, Entries: m.ContextCacheEntries,
			Stale: ss.serve, Fresh: ss.fresh})
		fmt.Fprintf(out, "port49d: store: the context cache is on: a session's context is read from it for up to %v, "+
			"at most %d entries; a revocation reaches it through the context feed, and through a store outage it is "+
			"served past %v until the listeners close\n", cc.TTL, cc.MaxEntries, cc.TTL)
	} else {
		ledger.DetachCache()
		fmt.Fprintf(out, "port49d: store: the context cache is off (%s.etcd.context_cache.ttl is not set)\n",
			cfg.Stores.SessionPath())
	}
	return stores{
		daemon:     daemon,
		author:     authorStore,
		etcd:       d,
		keyUse:     d,
		judged:     d,
		persistent: true,
		dir:        dir,
		fresh:      dc.fresh,
		follow:     follow,
		health: &health{every: h.Interval, timeout: e.CallTimeout, closeAfter: h.CloseAfter, openAfter: h.OpenAfter,
			check:  storeCheck(fd, d),
			passed: func() { closer.CloseCircuits("a store health check passed") }, m: m, state: &healthState{}, out: out},
		writes: ww,
		close: func() {
			d.Close()
			if !cfg.Stores.Shared {
				dir.close()
			}
		},
	}, nil
}

// directoryFault is a fault found when the directory opened after a snapshot
// start (N2): it ends port49d in every mode, a run after a store gone
// included, and is never a store gone.
type directoryFault struct{ error }

func (f *directoryFault) Unwrap() error { return f.error }

// keepServing is a check's fault that a run keeping its marks does not end
// on: said once, and the directory tried again (openDirectoryLater).
type keepServing struct{ error }

func (k *keepServing) Unwrap() error { return k.error }

// openDirectoryLater opens the directory store once it answers, trying
// on the store wait's schedule, on a run that serves from the marks or the snapshot it holds
// (R19). check (nil skips it) is the start checks the cold path runs
// (R27, R28), run before the handle is set: the configuration may have
// changed since the start that loaded the marks. A directory that does not
// answer, or whose check meets an outage or is a *keepServing, is closed,
// said once per reason, and tried again; any other fault of a check is
// returned (N2), the store closed: the caller ends the process on it. It
// returns nil with the handle set, or ctx.Err() when ctx ended first.
func openDirectoryLater(ctx context.Context, cfg config.Config, m *metrics.Metrics, out io.Writer, dir *dirHandle,
	proc string, check func(*etcdstore.Store) error) error {
	var say outageSayer
	for failed := 1; ; failed++ {
		s, err := attempt(ctx, cfg, directoryRef(cfg), m, out, true)
		if err == nil {
			if check != nil {
				err = check(s)
			}
			if err == nil {
				hookBrokerWrites(ctx, cfg, out, s, directoryRef(cfg)) // only the store that is kept: a closed one says nothing
				dir.set(s)
				return nil
			}
			s.Close()
			var keep *keepServing
			if ctx.Err() == nil && !errors.Is(err, store.ErrUnavailable) && !errors.As(err, &keep) {
				return err
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !waitForDirectory(ctx, out, &say, failed, proc, err) {
			return ctx.Err()
		}
	}
}

// waitForDirectory says why the directory store is not followed yet (once per
// reason) and waits failed's step of the store wait's schedule. It reports
// whether the wait passed.
func waitForDirectory(ctx context.Context, out io.Writer, say *outageSayer, failed int, proc string, err error) bool {
	say.say(out, fmt.Sprintf("%s: directory store: not followed yet (%v); serving from the marks this "+
		"process holds; trying again: %s", proc, err, storeScheduleText))
	return retryWait(ctx, failed, retryRnd)
}

// guardConfig is component's guard on etcd (Task 8a): the etcd block's, under
// the config path at (cfg.Stores.SessionPath()), bounds and breaker, its lines on out begun with proc (procOf), and a
// pool's store failing or refusing every call for hold_ttl ending the run
// as a store gone.
func guardConfig(proc, component, at string, e *config.EtcdConfig, m *metrics.Metrics, out io.Writer,
	gone func(error)) guard.Config {
	return guard.Config{Proc: proc, Component: component, CallTimeout: e.CallTimeout, BulkTimeout: e.BulkTimeout,
		MaxInFlight: map[guard.Pool]int{guard.Token: e.MaxInFlight.Token, guard.Context: e.MaxInFlight.Context,
			guard.Bulk: e.MaxInFlight.Bulk},
		Failures: e.Breaker.Failures, OpenFor: e.Breaker.OpenFor, Metrics: m.StoreGuard(),
		StopAfter: e.HoldTTL, HoldTTLKey: at + ".etcd.hold_ttl", Unhealthy: func(why string) { gone(&storeGone{why: why}) },
		Say: func(l string) { fmt.Fprintln(out, l) }}
}

// b2f is 1 for true, 0 for false: a gauge's reading of a bool.
func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// unopenableSayer is crypt.OnUnopenable's line (Ruling 14): which record,
// which key id, and what to do, once per (record, key id, kind) per 10
// minutes, so a fleet of logins under a retired key is one line, not one
// per login. The kind (sayerKind) keeps the upgrade's benign line from
// silencing a put-back or tamper line under the same key id, or the
// reverse: a store writer can put a form-3 record back at any key, and
// must not be able to turn every tamper line into the upgrade's (Task 7
// review I-1).
// Each process builds one and hands it to every Wrap, so its layers share
// its memory and say a key once, not once per layer. Every line begins
// prefix, the process's name, and names it as the one that does not hold
// a key: port49d's "port49d", port49-broker's "port49-broker". It
// remembers at most sayerMax entries, and forgets them all past it: a key id
// is the record's header, which whoever writes the store chooses, so the
// memory is bounded and the cost of forgetting is one repeated line
// (pre-flight M44).
func unopenableSayer(prefix string, keys crypt.Keys, out io.Writer, now func() time.Time) func(record, keyID string, why error) {
	const sayerMax = 64
	var mu sync.Mutex
	said := map[[3]string]time.Time{}
	window := keyWindow(keys)
	return func(record, keyID string, why error) {
		mu.Lock()
		defer mu.Unlock()
		k := [3]string{record, keyID, sayerKind(why)}
		if t, ok := said[k]; ok && now().Sub(t) < 10*time.Minute {
			return
		}
		if len(said) >= sayerMax {
			clear(said)
		}
		said[k] = now()
		if keyID == "" {
			// Too short to name a key: corrupt, not a key a rotation retired
			// (review m-3).
			fmt.Fprintf(out, prefix+": crypt: a %s names no key id: it was altered or is corrupt, and is treated "+
				"as unreadable\n", record)
			return
		}
		held := keyID == keys.Current.ID || keys.Previous != nil && keyID == keys.Previous.ID
		switch {
		case held && errors.Is(why, crypt.ErrEarlierForm):
			// The upgrade, said as the upgrade: at 3am "altered" across the
			// fleet reads as an attack (pre-flight I10).
			fmt.Fprintf(out, prefix+": crypt: a %s sealed by an earlier port49 (form 3) does not open: expected once "+
				"after the 7e upgrade; replaced at its user's next login\n", record)
			return
		case held && errors.Is(why, crypt.ErrNotLastWritten):
			// It opens, and is sealed below the newest write known at its key
			// (the ledger; plan 7e, Ruling 3).
			fmt.Fprintf(out, prefix+": crypt: a %s under key id %q is sealed below the newest write any port49 "+
				"process made there: it was put back, and is treated as unreadable\n", record, keyID)
			return
		case held:
			// A held key's record that will not open was altered: its bytes
			// fail authentication.
			fmt.Fprintf(out, prefix+": crypt: a %s failed authentication under key id %q: it was altered or is "+
				"corrupt, and is treated as unreadable\n", record, keyID)
			return
		}
		fmt.Fprintf(out, prefix+": crypt: a %s is sealed under key id %q, which this "+prefix+" does not hold (%s): "+
			"another port49 process has a key this one lacks, or a rotation retired that key while records it sealed "+
			"were live. "+keyAdvice+"\n", record, keyID, window)
	}
}

// sayerKind is which of unopenableSayer's lines why calls for, as far as
// the key id does not decide it: an earlier form, a put-back, or anything
// else.
func sayerKind(why error) string {
	switch {
	case errors.Is(why, crypt.ErrEarlierForm):
		return "earlier"
	case errors.Is(why, crypt.ErrNotLastWritten):
		return "below"
	}
	return "other"
}

// keyWindow names keys' ids for a line: "current "a", previous "b"".
func keyWindow(keys crypt.Keys) string {
	if keys.Previous != nil {
		return fmt.Sprintf("current %q, previous %q", keys.Current.ID, keys.Previous.ID)
	}
	return fmt.Sprintf("current %q, no previous", keys.Current.ID)
}

// checkSealKeys is the start's key check on etcd (Ruling 14): a store last
// written under a current key this window lacks is said, and gauged, and
// never refuses the start; then this window is recorded. A last window
// that does not decode is said and gauged the same, never echoed, and
// written over: a refused start would hand whoever can write the store a
// lockout of every start. Only an outage is returned, a call past bound
// among them. alarm is the process's (keyAlarm). With write false it
// writes nothing: port49d with no broker reads the record and warns, and
// its role cannot write meta/ (plan 7e). A record it can read again clears
// the alarm there; one written over cannot (keyAlarm.overwrote). No record
// at all leaves the alarm as it was. Its lines are port49d's
// (checkSealKeysAs).
func checkSealKeys(ctx context.Context, s *etcdstore.Store, keys crypt.Keys, m *metrics.Metrics, out io.Writer,
	bound time.Duration, alarm *keyAlarm, write bool) error {
	return checkSealKeysAs(ctx, "port49d", s, keys, m, out, bound, alarm, write)
}

// checkSealKeysAs is checkSealKeys with proc, the process's name, leading
// its lines and naming the process that does not hold a key:
// port49-broker's runner writes the record (plan 7e, Ruling 6).
func checkSealKeysAs(ctx context.Context, proc string, s *etcdstore.Store, keys crypt.Keys, m *metrics.Metrics,
	out io.Writer, bound time.Duration, alarm *keyAlarm, write bool) error {
	rctx, cancel := context.WithTimeout(ctx, bound)
	last, ok, err := s.SealKeys(rctx)
	cancel()
	undecodable := errors.Is(err, etcdstore.ErrSealKeysUndecodable)
	if err != nil && !undecodable {
		return fmt.Errorf("store: reading the last start's key ids: %w", err)
	}
	switch {
	case undecodable:
		over := "; this start's are written over it"
		if !write {
			over = ""
		}
		alarm.raise(storedKey{undecodable: true}, write, func() {
			fmt.Fprintf(out, "%s: crypt: the last start's key ids are unreadable (meta/seal_keys does not "+
				"decode), so records may be sealed under a key this %s does not hold (%s); any that are are "+
				"denied store_unavailable, and %s says each key id as it meets one%s\n", proc, proc, keyWindow(keys),
				proc, over)
		})
	case ok && holds(keys, last.Current):
		alarm.clear(func() {})
	case ok:
		id := crypt.LineKeyID(last.Current)
		alarm.raise(storedKey{current: last.Current}, write, func() {
			// Said before the start carries the policy into the kept contexts,
			// which leaves every one under an unheld key unjudged, never
			// revoked (refresh.go, ErrLeftUnderUnheldKey; spec, a start on
			// etcd, Keys): so it says they are denied until a start holds the
			// key, and that fixing it brings them back. Tokens are purged at
			// every start on etcd, so none is named.
			fmt.Fprintf(out, "%s: crypt: the store was last written by a port49 process whose current key is %q, "+
				"which this configuration does not hold (%s); the live sessions sealed under %q cannot be read, "+
				"and are denied store_unavailable until a start holds that key again; none is revoked for it. "+
				keyAdvice+"\n", proc, id, keyWindow(keys), id)
		})
	}
	alarm.gauge(m)
	if !write {
		return nil
	}
	cur := etcdstore.SealKeys{Current: keys.Current.ID, WrittenAt: time.Now().UTC()}
	if keys.Previous != nil {
		cur.Previous = keys.Previous.ID
	}
	pctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	return s.PutSealKeys(pctx, cur)
}

// attempt is one try at the store, as a start-wait loop runs it
// (pre-flight I9, I13, M33), on the one identity cfg's role names: the
// daemon's for port49d, the broker's for port49-broker (plan 7e, Ruling
// 1):
//  1. load the identity through keyfile, and check its validity and the
//     CA's;
//  2. probe the TLS handshake;
//  3. open the store, ping, and check the role.
//
// An outage is store.ErrUnavailable; a configuration fault is a
// *storeFault naming what is wrong. Each start says the certificate's
// expiry, once it succeeds.
func attempt(ctx context.Context, cfg config.Config, ref storeRef, m *metrics.Metrics, out io.Writer, floor bool) (*etcdstore.Store, error) {
	e := ref.cfg.Etcd
	at := ref.at + ".etcd"
	now := time.Now()
	pool, err := etcdCA(at, e, now)
	if err != nil {
		return nil, &storeFault{err}
	}
	name, id := "port49d", e.Port49d
	if cfg.Role == config.RoleBroker {
		name, id = "broker", *e.Broker
	}
	s, leaf, err := openIdentity(ctx, cfg, ref, m, out, pool, now, name, id, floor)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 4*e.CallTimeout)
	err = s.Ping(pctx)
	cancel()
	// port49d's start asks the session store to write before anything else
	// is judged, under enforced and unenforced roles alike: a store that
	// answers reads and takes no write must not be bound on, and is said as
	// what it is (issue #227). The offline commands and the broker do not ask.
	var roleRefusal error
	if err == nil && floor && name == "port49d" && !ref.dir {
		wctx, cancel := context.WithTimeout(ctx, 4*e.CallTimeout)
		perr := probeWrites(wctx, s, ref.scope)
		cancel()
		switch cause := writeCauseOf(perr); {
		case perr == nil:
		case cause == causeRole:
			roleRefusal = perr // the role check below names the missing grant
		default:
			err = &writesRefused{cause: cause, timeout: 4 * e.CallTimeout, err: perr}
		}
	}
	if err == nil {
		leaves := map[string]*x509.Certificate{name: leaf}
		if name == "broker" {
			err = checkRoles(ctx, nil, s, e, leaves, ref)
		} else {
			err = checkRoles(ctx, s, nil, e, leaves, ref)
		}
		if err == nil && roleRefusal != nil {
			// The role check did not run (roles: unenforced) or found nothing.
			err = fmt.Errorf("%s.port49d: %s %s (%v)", at, causeRole.what(0), causeRole.steps(), roleRefusal)
		}
		// A server start holds the store to the version floor (decision 53
		// ruling 9); the offline paths do not, so an emergency revoke against
		// an old cluster still runs.
		if err == nil && floor {
			vs := endpointVersions(s, ctx, e.Endpoints, e.CallTimeout)
			err = checkFloor(vs, ref.what(), out, procOf(cfg))
			if err == nil {
				sayEtcdSize(vs, ref.what(), out, procOf(cfg))
			}
		}
	}
	if err != nil && name == "broker" {
		err = brokerRefusal(err, ref.dir)
	}
	if err != nil {
		s.Close()
		if errors.Is(err, store.ErrUnavailable) {
			return nil, err
		}
		return nil, &storeFault{err}
	}
	m.StoreCertExpiry.WithLabelValues(ref.certLabel(name)).Set(float64(leaf.NotAfter.Unix()))
	whose := "the " + name + "'s"
	if name == "port49d" {
		whose = "port49d's"
	}
	fmt.Fprintf(out, "%s: %s: %s etcd certificate (CN=%s) is valid until %s (%d days)\n", procOf(cfg), ref.what(), whose,
		platform.Name(leaf.Subject.CommonName), leaf.NotAfter.UTC().Format(time.RFC3339), int(leaf.NotAfter.Sub(now).Hours()/24))
	return s, nil
}

// openIdentity opens the store as one component's identity, name in
// the etcd block: its certificate loaded and checked (identity) against pool
// at now, and its TLS handshake probed (probeTLS). What the etcd store
// skips, it says by key alone on out and counts (Task 7 review m-5): the
// process's lines, and port49_store_index_records_undecodable_total.
func openIdentity(ctx context.Context, cfg config.Config, ref storeRef, m *metrics.Metrics, out io.Writer,
	pool *x509.CertPool, now time.Time, name string, id config.EtcdIdentity, watch bool) (*etcdstore.Store, *x509.Certificate, error) {
	e := ref.cfg.Etcd
	at := ref.at + ".etcd"
	tc, leaf, err := identityAt(at+"."+name, id, pool, now)
	if err != nil {
		return nil, nil, err
	}
	if err := probeTLS(ctx, at, e.Endpoints, tc, 4*e.CallTimeout); err != nil {
		return nil, nil, err
	}
	if watch {
		members := func(ctx context.Context) {
			recordServerCerts(ctx, e.Endpoints, tc, 4*e.CallTimeout, m, ref.certLabel(name))
		}
		if lf := liveFilesOf(ctx); lf != nil {
			// The members' certificates are looked at again each hour, since etcd reads its own renewed ones.
			liveStoreClient(lf, tc, id, ref, name, m, out, procOf(cfg), members)
		}
		// The members' and the CA's expiry, for the alerts: it must not hold up the start, so it runs on its own.
		go members(context.WithoutCancel(ctx))
	}
	proc := procOf(cfg)
	logf := func(format string, args ...any) { fmt.Fprintf(out, proc+": "+ref.what()+": "+format+"\n", args...) }
	s, err := etcdstore.Open(etcdstore.Config{Endpoints: e.Endpoints, Prefix: e.Prefix, LeaseGrace: e.LeaseGrace, CallTimeout: e.CallTimeout,
		TLS: tc, Logf: logf, IndexUndecodable: m.IndexRecordsUndecodable, MemberSuspect: m.StoreMemberSuspect,
		FastFail:      func(reason string) { m.StoreFastFail.WithLabelValues(reason).Inc() },
		LegsColocated: func(feed string, on bool) { m.StoreFeedLegsColocated.WithLabelValues(feed).Set(b2f(on)) }})
	if err != nil {
		return nil, nil, &storeFault{fmt.Errorf("%s.%s: %w", at, name, err)}
	}
	return s, leaf, nil
}

// etcdCA reads the etcd CA file (public) and refuses one with a certificate outside its validity window. at is
// the etcd block's config path.
func etcdCA(at string, e *config.EtcdConfig, now time.Time) (*x509.CertPool, error) {
	pool, cas, err := caCerts(e.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%s.ca_file %s: %w", at, e.CAFile, err)
	}
	for _, ca := range cas {
		if now.After(ca.NotAfter) || now.Before(ca.NotBefore) {
			return nil, fmt.Errorf("%s.ca_file %s: CA %s is valid only from %s to %s; "+
				"replace it", at, e.CAFile, platform.Subject(ca), ca.NotBefore.UTC().Format(time.RFC3339), ca.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	return pool, nil
}

// checkEtcdFiles is what a start judges of each etcd store's files before it asks etcd anything: the CA, and
// the component's client certificate and key. Every fault is returned.
func checkEtcdFiles(cfg config.Config, now time.Time) []error {
	var refs []storeRef
	if cfg.Stores.Session.Backend == config.BackendEtcd {
		refs = append(refs, sessionRef(cfg))
		if !cfg.Stores.Shared {
			refs = append(refs, directoryRef(cfg))
		}
	}
	var errs []error
	for _, ref := range refs {
		e := ref.cfg.Etcd
		at := ref.at + ".etcd"
		if _, err := etcdCA(at, e, now); err != nil {
			errs = append(errs, err)
		}
		name, id := "port49d", e.Port49d
		if cfg.Role == config.RoleBroker {
			name, id = "broker", *e.Broker
		}
		if err := checkIdentityAt(at+"."+name, id, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// identityAt loads one component's client certificate through keyfile,
// which refuses a symlink, a mode group or other can read, a foreign
// owner and an oversize file, all at the read (pre-flight I13). A
// certificate that does not parse is refused naming both files (Task
// 11), and so is one whose CN is etcd's root (Ruling T11-a). It then
// checks the leaf's validity window against now (I9). An expired or
// not-yet-valid certificate is a storeFault naming the file, the CN and
// the instant, never "not answering". at is the config path its errors name.
func identityAt(at string, id config.EtcdIdentity, pool *x509.CertPool, now time.Time) (*tls.Config, *x509.Certificate, error) {
	pair, err := keyfile.LoadX509KeyPair(id.CertFile, id.KeyFile)
	if err != nil {
		return nil, nil, &storeFault{fmt.Errorf("%s (cert_file %s, key_file %s): %w", at, id.CertFile,
			id.KeyFile, err)}
	}
	leaf, err := leafOf(at, id, pair.Certificate[0], now)
	if err != nil {
		return nil, nil, &storeFault{err}
	}
	return &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, leaf, nil
}

// leafOf parses an identity's leaf certificate and judges it: it must parse, its CN may not be etcd's root,
// and now must be inside its validity window. identityAt and check-config share it, so the words agree.
func leafOf(at string, id config.EtcdIdentity, der []byte, now time.Time) (*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%s: certificate %s, for key_file %s, does not parse: %w", at, id.CertFile, id.KeyFile, err)
	}
	switch {
	case leaf.Subject.CommonName == etcdstore.RootUser:
		return nil, fmt.Errorf("%s: certificate %s: its CN is %q, etcd's administrator, "+
			"which bypasses every role: give the component a certificate of its own", at, id.CertFile,
			etcdstore.RootUser)
	case now.After(leaf.NotAfter):
		return nil, fmt.Errorf("%s: certificate %s (CN=%s) expired at %s; renew it", at,
			id.CertFile, platform.Name(leaf.Subject.CommonName), leaf.NotAfter.UTC().Format(time.RFC3339))
	case now.Before(leaf.NotBefore):
		return nil, fmt.Errorf("%s: certificate %s (CN=%s) is not valid until %s; check "+
			"this host's clock", at, id.CertFile, platform.Name(leaf.Subject.CommonName), leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	return leaf, nil
}

// checkIdentityAt is identityAt without the key's contents: the pair's files are checked (stat only), and the
// public certificate is parsed and judged as identityAt judges it.
func checkIdentityAt(at string, id config.EtcdIdentity, now time.Time) error {
	leaf, err := keyfile.CheckX509KeyPair(id.CertFile, id.KeyFile)
	if err != nil {
		return fmt.Errorf("%s (cert_file %s, key_file %s): %w", at, id.CertFile, id.KeyFile, err)
	}
	_, err = leafOf(at, id, leaf.Raw, now)
	return err
}

// probeTLS completes a TLS handshake with each endpoint in turn as the
// component, then reads once, briefly (pre-flight I9). Under TLS 1.3 etcd
// refuses a client certificate after the handshake, with an alert on the
// first read, and clientv3 would report that only as a deadline. So:
//   - one endpoint that completes is enough, whichever it is in the list: a
//     fault confined to another member is that member's, and the client
//     uses the ones that verify;
//   - when none completes, a certificate the server refuses, or a server
//     certificate this CA does not verify, is a storeFault naming the first
//     endpoint that showed it;
//   - otherwise an endpoint that does not answer is store.ErrUnavailable.
func probeTLS(ctx context.Context, at string, endpoints []string, tc *tls.Config, timeout time.Duration) error {
	var last error
	var fault *storeFault
	for _, ep := range endpoints {
		u, err := url.Parse(ep)
		if err != nil {
			return &storeFault{fmt.Errorf("%s.endpoints %q: %w", at, ep, err)}
		}
		dctx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := (&tls.Dialer{Config: tc}).DialContext(dctx, "tcp", u.Host)
		cancel()
		if err != nil {
			if tlsFault(err) {
				if fault == nil {
					fault = &storeFault{fmt.Errorf("etcd at %s: the TLS handshake failed: %w", ep, err)}
				}
				continue
			}
			last = err
			continue
		}
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, rerr := conn.Read(make([]byte, 1))
		conn.Close()
		if rerr != nil && tlsFault(rerr) {
			if fault == nil {
				fault = &storeFault{fmt.Errorf("etcd at %s refused this certificate: %w", ep, rerr)}
			}
			continue
		}
		return nil
	}
	if fault != nil {
		return fault
	}
	return fmt.Errorf("%w: %v", store.ErrUnavailable, last)
}

// tlsFault is an error about the certificates, not the network: an alert
// the server sent (crypto/tls spells it "remote error: tls: …"; its type
// is unexported, as the agent's certificateAlerts says), or a chain this
// side would not verify.
func tlsFault(err error) bool {
	var verr *tls.CertificateVerificationError
	var uerr x509.UnknownAuthorityError
	var herr x509.HostnameError
	return errors.As(err, &verr) || errors.As(err, &uerr) || errors.As(err, &herr) ||
		strings.Contains(err.Error(), "remote error: tls:")
}

// checkRoles is Ruling 10's start check, its refusal naming the identity
// and the fix. Under roles: unenforced the daemon's is not run,
// since its roles are not in force by the operator's choice; the broker's
// still is, so neither identity is etcd's root and the broker's reach is
// whole (Task 11). Each process holds one identity (plan 7e): d is nil on
// port49-broker, and b on port49d.
func checkRoles(ctx context.Context, d, b *etcdstore.Store, e *config.EtcdConfig, leaves map[string]*x509.Certificate,
	ref storeRef) error {
	at := ref.at + ".etcd"
	cctx, cancel := context.WithTimeout(ctx, 4*e.CallTimeout)
	defer cancel()
	if d != nil && e.Roles != config.RolesUnenforced {
		if err := d.CheckIdentityAt(cctx, false, ref.scope); err != nil {
			if errors.Is(err, etcdstore.ErrNotSeparated) {
				return fmt.Errorf("%s.port49d: its identity (CN=%s): %w: etcd's roles for port49 are not in force "+
					"(auth disabled, or that user holds the broker's or root's role). Run 'port49d store-roles --config …' "+
					"and apply its output as etcd's root. Then turn etcd's authentication on, once, as etcd's root: "+
					"'etcdctl user add root --no-password && etcdctl user grant-role root root && etcdctl auth enable'. "+
					"'etcdctl auth status' says whether it is on",
					at, platform.Name(leaves["port49d"].Subject.CommonName), err)
			}
			return fmt.Errorf("%s.port49d: its identity (CN=%s): %w", at, platform.Name(leaves["port49d"].Subject.CommonName), err)
		}
	}
	if b == nil {
		return nil
	}
	if err := b.CheckIdentityAt(cctx, true, ref.scope); err != nil {
		return brokerRolesError(at, platform.Name(leaves["broker"].Subject.CommonName), err)
	}
	return nil
}

// brokerRolesError is the broker's identity check failing with err. The roles
// hint goes only on a refusal; a full etcd names its alarm, and any other
// error is said as it is.
func brokerRolesError(at, cn string, err error) error {
	if errors.Is(err, etcdstore.ErrMissingGrant) { // the refusal names the grant itself
		return fmt.Errorf("%s.broker: its identity (CN=%s): %w", at, cn, err)
	}
	switch {
	case errors.Is(err, etcdstore.ErrNoSpace):
		return fmt.Errorf("%s.broker: its identity (CN=%s): %w; etcd's space quota is exceeded (alarm NOSPACE): "+
			"compact and defragment etcd, then disarm the alarm (steps: %s#etcd-make-room)", at, cn, err, etcdPage)
	case errors.Is(err, etcdstore.ErrRefused), errors.Is(err, etcdstore.ErrNotSeparated):
		return fmt.Errorf("%s.broker: its identity (CN=%s): %w; give the broker an etcd user of its own and "+
			"apply 'port49d store-roles' output", at, cn, err)
	}
	return fmt.Errorf("%s.broker: its identity (CN=%s): %w", at, cn, err)
}

// caCerts is the CA file's certificates, and a pool of them.
func caCerts(path string) (*x509.CertPool, []*x509.Certificate, error) {
	raw, err := fence.Read(path, fence.TrustFileMax, "etcd ca_file")
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		pool.AddCert(c)
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, nil, errors.New("no certificate in it")
	}
	return pool, out, nil
}

// sweepLoop runs the index sweep every interval (Ruling 6), then finds
// the contexts the index lost and has the broker re-index and judge them
// (re-check IA2), saying only a failure. ReindexContexts says what it
// found. Each half has half the interval of its own, so a slow sweep
// cannot starve the re-index (pre-flight re-check 2 M-B5). After each, it
// prunes the ledger's marks past their keep (crypt.Ledger.Prune).
func sweepLoop(ctx context.Context, s *etcdstore.Store, brk *broker.Broker, ledger *crypt.Ledger,
	every time.Duration, out io.Writer) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sctx, cancel := context.WithTimeout(ctx, every/2)
		if _, _, err := s.Sweep(sctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(out, "port49-broker: runner: the index sweep did not finish (%v); it runs again in %v\n", err, every)
		}
		cancel()
		uctx, cancel := context.WithTimeout(ctx, every/2)
		refs, err := s.Unindexed(uctx)
		if err == nil {
			_, err = brk.ReindexContexts(uctx, refs)
		}
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(out, "port49-broker: runner: finding the contexts the index lost did not finish (%v); it runs again "+
				"in %v\n", err, every)
		}
		cancel()
		ledger.Prune(time.Now())
	}
}

// ledgerPruneEvery is how often pruneLoop prunes the ledger where no sweep
// runs: on the memory store, and on port49d beside port49-broker.
const ledgerPruneEvery = 10 * time.Minute

// pruneLoop prunes the ledger's marks past their keep every interval
// until ctx ends: sweepLoop's prune, where no sweep runs.
func pruneLoop(ctx context.Context, ledger *crypt.Ledger, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ledger.Prune(time.Now())
		}
	}
}

// nameRefusedGrants has ww name the grant a probe was refused. Under
// unenforced roles the daemon's grants are not the operator's to edit, so
// nothing is named and the generic words say it, as the start does.
func nameRefusedGrants(ww *writeWatch, d *etcdstore.Store, scope etcdstore.Scope, roles string) {
	if roles == config.RolesUnenforced {
		return
	}
	ww.refused = func(ctx context.Context) (etcdstore.RefusedOp, bool, error) { return d.RefusedProbeGrant(ctx, scope) }
}
