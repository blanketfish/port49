package port49d

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// brokerWrites tells the operator, once, that etcd refuses port49-broker's
// writes, and once more when it takes them again (issue #262). The broker
// answers the refused request with store_unavailable, which says nothing of
// the cause, and its /readyz stays 200 on purpose: every broker shares the
// etcd, so taking them out of rotation helps nobody. This line is where the
// cause is said.
//
// refused is told of each write etcd refuses for space, for corruption or by
// the roles (etcdstore.OnWriteRefused), from any request's goroutine. The
// first one of an episode starts the one goroutine that says it and probes
// every writeProbeEvery until etcd would take a write; the ones that come
// meanwhile add nothing.
type brokerWrites struct {
	ctx     context.Context
	out     io.Writer
	store   string // "etcd, the session store"; a comma follows it in every line
	effect  string // what the refusal costs
	probe   func(context.Context) error
	timeout time.Duration

	mu    sync.Mutex
	cause writeCause // "" while no episode runs
}

// refused is the OnWriteRefused listener. It never blocks.
func (w *brokerWrites) refused(err error) {
	cause := writeCauseOf(err)
	w.mu.Lock()
	running := w.cause != ""
	if !running {
		w.cause = cause
	}
	w.mu.Unlock()
	if !running {
		go w.episode(cause)
	}
}

// Where the broker's writes go, and what a refusal there costs.
const (
	sessionStoreName   = "etcd, the session store"
	sessionStoreEffect = "nobody can get a token"
	directoryName      = "etcd, the directory store"
	directoryEffect    = "revocations and logouts cannot be recorded"
)

// brokerStoreWords are the name and the cost of the store a broker's ref is.
func brokerStoreWords(dir bool) (name, effect string) {
	if dir {
		return directoryName, directoryEffect
	}
	return sessionStoreName, sessionStoreEffect
}

// brokerText is what is wrong with store for c, what it costs, and what to
// do. c is full, corrupt or the role.
func brokerText(c writeCause, store, effect string) string {
	var what string
	switch c {
	case causeFull:
		what = store + ", is full: it answers reads and refuses writes, so " + effect + "."
	case causeCorrupt:
		what = store + ", reports corruption: it refuses every write, so " + effect + "."
	default:
		what = "port49-broker's role in " + store + ", may not read or write a key it needs, so " + effect + "."
	}
	return what + " " + c.steps()
}

// words is brokerText as one line of the running broker's stderr.
func (w *brokerWrites) words(c writeCause) string {
	line := "port49-broker: store: " + brokerText(c, w.store, w.effect)
	if c != causeCorrupt {
		line += " port49-broker needs no restart."
	}
	return line
}

// brokerRefused is a broker's start that etcd refused for space or for
// corruption while it answers reads. It is an outage to the start's wait
// (Unwrap keeps store.ErrUnavailable) and says what it is.
type brokerRefused struct {
	text string
	err  error
}

func (e *brokerRefused) Error() string { return e.text + " (" + e.err.Error() + ")" }
func (e *brokerRefused) Unwrap() error { return e.err }

// brokerRefusal is err as a brokerRefused when a broker's start was refused
// for space or for corruption on the store ref names, and err otherwise.
func brokerRefusal(err error, dir bool) error {
	var c writeCause
	switch {
	case errors.Is(err, etcdstore.ErrNoSpace):
		c = causeFull
	case errors.Is(err, etcdstore.ErrCorrupt):
		c = causeCorrupt
	default:
		return err
	}
	name, effect := brokerStoreWords(dir)
	return &brokerRefused{text: brokerText(c, name, effect), err: err}
}

// episode says the cause, then probes until etcd takes writes again, and says
// that. A probe that is refused for another cause says that cause once.
func (w *brokerWrites) episode(cause writeCause) {
	fmt.Fprintln(w.out, w.words(cause))
	t := time.NewTicker(writeProbeEvery)
	defer t.Stop()
	for {
		select {
		case <-w.ctx.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(w.ctx, w.timeout)
		err := w.probe(pctx)
		cancel()
		if w.ctx.Err() != nil {
			return
		}
		if err == nil {
			w.mu.Lock()
			w.cause = ""
			w.mu.Unlock()
			fmt.Fprintf(w.out, "port49-broker: store: %s, takes the broker's writes again.\n", w.store)
			return
		}
		if c := writeCauseOf(err); c != causeHanging && c != cause {
			cause = c
			w.mu.Lock()
			w.cause = c
			w.mu.Unlock()
			fmt.Fprintln(w.out, w.words(c))
		}
	}
}
