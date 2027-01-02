package port49d

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// scriptedProbes makes port49d's write probes answer from a script, one letter
// each, the last repeated: t a timeout, f a full store, r a refusal by the
// roles, o the real probe. It records when each was made.
type scriptedProbes struct {
	mu     sync.Mutex
	script string
	begun  time.Time
	at     []time.Duration
}

func useProbes(t *testing.T, script string) *scriptedProbes {
	t.Helper()
	p := &scriptedProbes{script: script}
	old := probeWrites
	t.Cleanup(func() { probeWrites = old })
	probeWrites = func(ctx context.Context, s *etcdstore.Store, scope etcdstore.Scope) error {
		p.mu.Lock()
		n := len(p.at)
		p.at = append(p.at, time.Since(p.begun))
		c := p.script[min(n, len(p.script)-1)]
		p.mu.Unlock()
		switch c {
		case 't':
			<-ctx.Done()
			return fmt.Errorf("%w: context deadline exceeded", store.ErrUnavailable)
		case 'f':
			return errFull
		case 'r':
			return errRole
		}
		return s.ProbeWrites(ctx, scope)
	}
	return p
}

func (p *scriptedProbes) times() []time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]time.Duration(nil), p.at...)
}

// startTimes runs port49d on a real etcd whose write probes answer as the
// script says, and returns when it said it was listening and when each probe
// was made. every and soon are the probe schedules; PORT49_QUICKSTART_REAL=1
// keeps the real 10 s and 1 s.
func startTimes(t *testing.T, script string, wait time.Duration) (listening time.Duration, probes []time.Duration, out *syncBuffer) {
	t.Helper()
	oldEvery, oldSoon := writeProbeEvery, writeSoonEvery
	t.Cleanup(func() { writeProbeEvery, writeSoonEvery = oldEvery, oldSoon })
	if os.Getenv("PORT49_QUICKSTART_REAL") == "" {
		writeProbeEvery, writeSoonEvery = 400*time.Millisecond, 100*time.Millisecond
	}
	out = &syncBuffer{}
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = out
	cfg, _ := etcdSplit(t)
	shortCalls(t, cfg)
	p := useProbes(t, script)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	p.mu.Lock()
	p.begun = time.Now()
	p.mu.Unlock()
	go func() { done <- run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error(errDidNotStop)
		}
	})
	limit := time.Now().Add(120 * time.Second)
	for time.Now().Before(limit) {
		if strings.Contains(out.String(), "port49d: listening on ") {
			listening = time.Since(p.begun)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if listening == 0 {
		t.Fatalf("not listening within 120s:\n%s", out.String())
	}
	wait += writeSoonEvery
	if os.Getenv("PORT49_QUICKSTART_REAL") != "" && strings.HasPrefix(script, "toto") {
		wait = 35 * time.Second // three of the real 10 s probes after the open
	}
	time.Sleep(wait)
	t.Logf("script %s: listening at %v; probes at %v", script, listening.Round(10*time.Millisecond), p.times())
	return listening, p.times(), out
}

// One slow write at the start: the listeners open at the first accepted probe,
// and the next probe follows soon, not after a full interval.
func TestAStartAfterOneSlowWriteOpensAtTheFirstAcceptedProbe(t *testing.T) {
	for _, script := range []string{"to", "tto"} {
		t.Run(script, func(t *testing.T) {
			listening, probes, out := startTimes(t, script, 0)
			if listening > 8*time.Second {
				t.Errorf("%s: listening after %v, want the first accepted probe", script, listening)
			}
			if n := len(script) + 1; len(probes) < n {
				t.Fatalf("%s: %d probes, want the soon one (%d)\n%s", script, len(probes), n, out.String())
			}
			if gap := probes[len(script)] - listening; gap > writeSoonEvery+500*time.Millisecond {
				t.Errorf("%s: the next probe came %v after the open, want about %v", script, gap, writeSoonEvery)
			}
			if strings.Contains(out.String(), "consecutive write probes are accepted") {
				t.Errorf("%s: waited for accepted probes:\n%s", script, out.String())
			}
		})
	}
}

// A timeout and then a refusal by space (or by the roles, which reaches the
// start as a fault) keeps the five accepted probes.
func TestAStartThatMetAFullStoreAfterATimeoutKeepsTheFiveProbes(t *testing.T) {
	listening, probes, out := startTimes(t, "tfooooooo", 0)
	if listening < 5*400*time.Millisecond {
		t.Errorf("listening after %v, want after five accepted probes 400ms apart\n%s", listening, out.String())
	}
	if len(probes) < 8 {
		t.Errorf("%d probes, want the timeout, the refusal and five accepted", len(probes))
	}
}

// A store that flaps at the start does not open and close in turns: it opens
// once, and five scheduled probes in a row are needed to close it.
func TestAFlappingStoreAtStartOpensOnceAndStaysOpen(t *testing.T) {
	_, _, out := startTimes(t, "totototototototototototo", 4*time.Second)
	if n := strings.Count(out.String(), "port49d: listening on "); n != 1 {
		t.Errorf("listening said %d times:\n%s", n, out.String())
	}
	if strings.Contains(out.String(), "closing every listener") || strings.Contains(out.String(), "closed its listeners") {
		t.Errorf("a flapping store closed the listeners:\n%s", out.String())
	}
}
