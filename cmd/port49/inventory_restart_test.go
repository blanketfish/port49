//go:build linux

package main

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/testpki"
)

// restart is port49-inventory stopped and started again on the same state_dir: a new Syncer and new runs, behind a new address, and the
// broker asks that one from now on.
func (l *syncLab) restart(t *testing.T) {
	t.Helper()
	old := l.svc.syncer
	m := inventory.NewMetrics(prometheus.NewRegistry())
	s := &inventory.Syncer{Sources: old.Sources, MaxRemovedPercent: old.MaxRemovedPercent, PolicyFile: old.PolicyFile, Key: old.Key,
		Metrics: m, Now: time.Now, Log: io.Discard, State: old.State}
	if err := s.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	runs := inventory.NewRuns(s, io.Discard)
	t.Cleanup(runs.Close)
	api := &inventory.API{Syncer: s, Runs: runs, Readers: []string{testpki.InvDaemonID}, Brokers: []string{testpki.InvBrokerID}, Now: time.Now,
		Log: io.Discard, Metrics: m}
	pki := filepath.Dir(l.svc.ca)
	url := serveTLS(t, pki, func(cas *inventory.ClientCAs) http.Handler { api.CAs = cas; return api.Handler() })
	c, err := inventory.NewClient(url, l.svc.ca, filepath.Join(pki, testpki.InvBrokerCert), filepath.Join(pki, testpki.InvBrokerKey))
	if err != nil {
		t.Fatal(err)
	}
	l.via.mu.Lock()
	l.via.inner = c
	l.via.mu.Unlock()
	l.svc.syncer = s
}

// port49-inventory restarts between the look and the approval: the list it showed is kept on disk, so the same ID is approved, as
// shown and with one touch, and nothing but the two devices on it goes out.
func TestARestartBetweenTheLookAndTheApproval(t *testing.T) {
	l := newSyncLab(t)
	id := l.hold(t)
	l.restart(t)
	code, out := both("inventory", "sync", "--approve", id)
	if code != 0 || l.touch.Signs() != 1 || !strings.Contains(out, "Approve list "+id+": 2 devices") ||
		!strings.Contains(out, "Approved: 2 devices") {
		t.Fatalf("exit %d, signs %d:\n%s", code, l.touch.Signs(), out)
	}
}

// A list that was approved already asks for no second touch: the plan's table says "nothing on this list waits any more".
// (it was: the service kept the whole list, so the touch was asked for before the service said "Already approved").
func TestASpentListAsksForNoTouch(t *testing.T) {
	l := newSyncLab(t)
	id := l.hold(t)
	if code, out := both("inventory", "sync", "--approve", id); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	code, out := both("inventory", "sync", "--approve", id)
	if code != 0 || l.touch.Signs() != 1 || out != "nothing on this list waits any more\n" {
		t.Fatalf("exit %d, signs %d:\n%s", code, l.touch.Signs(), out)
	}
}
