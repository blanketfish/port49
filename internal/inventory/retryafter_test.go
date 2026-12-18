package inventory

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/plainwords"
	"github.com/blanketfish/port49/internal/sot"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// limited is the error of a source that answers 429 with this Retry-After.
func limited(t *testing.T, after string) error {
	t.Helper()
	srv, ca := sottest.TLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", after)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	src, err := sot.New(sot.Config{Name: "a", Product: "netbox", URL: srv.URL, CAFile: ca, Token: sot.NewSecret("t")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = src.Fetch(context.Background()); sot.RetryAfter(err) == 0 {
		t.Fatalf("%v has no time", err)
	}
	return err
}

func TestASourceThatAsksToWaitIsLeftAlone(t *testing.T) {
	rig := newUnreadRig(t)
	ctx := context.Background()
	rig.src.err = limited(t, "1800")
	rig.src.reads = 0
	read := func(what string, want int) {
		t.Helper()
		if rig.src.reads != want {
			t.Fatalf("%s: read %d times, want %d", what, rig.src.reads, want)
		}
	}
	rig.s.Sync(ctx, "schedule", "a")
	read("the first", 1)
	const until = "It asks port49-inventory to wait, so the next read is after 2026-12-18T05:30:00Z"
	if out := rig.out.String(); !strings.Contains(out, "answered HTTP 429: too many requests. "+until) || rig.failing() != 1 {
		t.Fatalf("failing %v: %s", rig.failing(), out)
	} else if words := plainwords.Find(until); len(words) > 0 {
		t.Errorf("says %q", words)
	}

	counted := testutil.CollectAndCount(rig.s.Metrics.Syncs)
	for range 5 { // 25 minutes
		rig.later(5 * time.Minute)
		rig.s.Retry(ctx)
		rig.s.Sync(ctx, "schedule", "a")
		rig.s.Sync(ctx, "webhook", "a")
	}
	read("during the wait", 1)
	if testutil.CollectAndCount(rig.s.Metrics.Syncs) != counted || rig.failing() != 1 {
		t.Error("a sync that did nothing was counted, or ended the alert")
	}
	// The other source goes on, and a person's command goes through.
	rig.b.inv = spines(11)
	if res := rig.s.Sync(ctx, "schedule", "b"); res.Outcome != OutcomePublished || !rig.has("spine-11") {
		t.Fatalf("%+v", res)
	}
	rig.s.Sync(ctx, "api")
	read("the command", 2)

	// The command's answer began a new half hour, and Retry reads the source once it is over.
	rig.later(29 * time.Minute)
	rig.s.Retry(ctx)
	read("before the end", 2)
	rig.src.err = nil
	rig.later(time.Minute)
	rig.s.Retry(ctx)
	read("at the end", 3)
	if n := strings.Count(rig.out.String(), "too many requests"); n != 1 || rig.failing() != 0 {
		t.Errorf("said %d times, failing %v:\n%s", n, rig.failing(), rig.out)
	}
	rig.s.Sync(ctx, "schedule", "a")
	read("after it", 4)
}

// A wrong value must not stop the syncs for days, and a short one doesn't bring the retry forward.
func TestTheWaitHasLimits(t *testing.T) {
	for after, want := range map[string]time.Duration{"864000": time.Hour, "30": 5 * time.Minute} {
		rig := newUnreadRig(t)
		rig.src.err, rig.src.reads = limited(t, after), 0
		rig.s.Sync(context.Background(), "schedule", "a")
		rig.later(want - time.Second)
		if rig.s.Retry(context.Background()); rig.src.reads != 1 {
			t.Errorf("%s: read before %s", after, want)
		}
		rig.later(time.Second)
		if rig.s.Retry(context.Background()); rig.src.reads != 2 {
			t.Errorf("%s: not read after %s", after, want)
		}
	}
}

// After a restart a source with no last answer is read again by every sync. One that asks to wait isn't, and the others still
// wait for it if it can't be filled in.
func TestASourceWithNoLastAnswerIsLeftAloneToo(t *testing.T) {
	rig := newUnreadRig(t)
	c := &memSource{name: "c", err: limited(t, "1800")}
	rig.s.Sources = append(rig.s.Sources, c)
	rig.sync(t)
	rig.out.Reset()
	c.reads = 0
	res := rig.s.Sync(context.Background(), "schedule", "b")
	if res.Outcome != OutcomeFailed || c.reads != 0 || !strings.Contains(res.Reason, "too many requests") || rig.out.Len() != 0 {
		t.Fatalf("%+v, read %d times: %s", res, c.reads, rig.out)
	}
	c.err, c.inv = nil, admission.Inventory{}
	if res := rig.s.Sync(context.Background(), "api"); res.Outcome != OutcomeUnchanged || c.reads != 1 {
		t.Fatalf("%+v", res)
	}
}

// Each try brings another time, and that is no new failure, after a restart either.
func TestTheWaitOfAnUnreadSourceIsSaidOnce(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = limited(t, "1800")
	rig.again(t, time.Hour)
	for range 3 {
		rig.sync(t)
		rig.later(31 * time.Minute)
		rig.s.Retry(context.Background())
	}
	if n := strings.Count(rig.out.String(), "too many requests"); n != 1 || rig.src.reads < 4 {
		t.Errorf("said %d times in %d reads:\n%s", n, rig.src.reads, rig.out)
	}
}

// A command in the middle of the wait finds the source down. What it asked for before still holds.
func TestAnotherFailureDoesNotEndTheWait(t *testing.T) {
	rig := newUnreadRig(t)
	ctx := context.Background()
	rig.src.err = limited(t, "3600")
	rig.s.Sync(ctx, "schedule", "a")
	rig.later(10 * time.Minute)
	rig.src.err = errors.New("connection refused")
	rig.s.Sync(ctx, "api")
	rig.src.reads = 0
	for range 9 { // 45 minutes
		rig.later(5 * time.Minute)
		rig.s.Retry(ctx)
	}
	if rig.src.reads != 0 {
		t.Fatalf("read %d times before the end", rig.src.reads)
	}
	// After the end it is a failure as any other.
	for range 3 {
		rig.later(5 * time.Minute)
		rig.s.Retry(ctx)
	}
	if rig.src.reads != 3 {
		t.Fatalf("read %d times after the end", rig.src.reads)
	}
}

// The service keeps no wait of a dry run, so the dry run names no time.
func TestADryRunNamesNoTimeToWait(t *testing.T) {
	rig := newUnreadRig(t)
	rig.src.err = limited(t, "1800")
	if res := rig.s.Preview(context.Background()); !strings.Contains(res.Reason, "too many requests") || strings.Contains(res.Reason, "next read") {
		t.Errorf("%+v", res)
	}
}

// A copy in mirror_dir that is behind is tried again though the only source that is due asks to wait.
func TestTheMirrorDoesNotWaitForTheSource(t *testing.T) {
	rig := newUnreadRig(t)
	ctx := context.Background()
	rig.src.err = limited(t, "3600")
	rig.s.Sync(ctx, "schedule", "a")
	rig.s.State.MirrorDir = t.TempDir()
	rig.later(5 * time.Minute)
	rig.s.Sync(ctx, "schedule", "a")
	if m, err := rig.s.State.Mirror(rig.s.keys()); err != nil || m == nil || m.Doc.Sequence != rig.s.Current().Doc.Sequence {
		t.Errorf("%+v, %v", m, err)
	}
}
