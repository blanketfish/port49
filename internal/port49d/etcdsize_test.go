package port49d

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

const gib = int64(1) << 30

func sizeVersion(ep string, size, quota int64) etcdstore.EndpointVersion {
	return etcdstore.EndpointVersion{Endpoint: ep, Version: "3.6.15", DBSize: size, Quota: quota}
}

// The default limit is one line for every member on it, with what happens
// at the limit and what to do.
func TestTheDefaultEtcdLimitIsOneWarningForTheCluster(t *testing.T) {
	var out bytes.Buffer
	sayEtcdSize([]etcdstore.EndpointVersion{sizeVersion("https://e1:2379", 1<<20, 2*gib),
		sizeVersion("https://e2:2379", 1<<20, 2*gib), sizeVersion("https://e3:2379", 1<<20, 8*gib)},
		"session store", &out, "port49d")
	got := out.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "https://e1:2379, https://e2:2379") ||
		strings.Contains(got, "e3") || !strings.Contains(got, "2 GiB size limit, etcd's default") ||
		!strings.Contains(got, "refuses every write") || !strings.Contains(got, "no login by token works") ||
		!strings.Contains(got, "quota-backend-bytes") || !strings.Contains(got, "auto-compaction") ||
		!strings.Contains(got, "compact and defragment") || !strings.Contains(got, storesPage+"#etcd-make-room") || !strings.HasPrefix(got, "port49d: session store: ") {
		t.Fatalf("%q", got)
	}
}

// More than 80% of the limit used is its own line, once, whatever the limit.
func TestAnEtcdOverEightyPercentFullIsOneWarning(t *testing.T) {
	var out bytes.Buffer
	sayEtcdSize([]etcdstore.EndpointVersion{sizeVersion("https://e1:2379", 7*gib, 8*gib),
		sizeVersion("https://e2:2379", 7*gib, 8*gib), sizeVersion("https://e3:2379", 6*gib, 8*gib)},
		"session store", &out, "port49d")
	got := out.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "https://e1:2379 (87%), https://e2:2379 (87%)") ||
		strings.Contains(got, "e3") || strings.Contains(got, "default") || !strings.Contains(got, "compact and defragment") || !strings.Contains(got, storesPage+"#etcd-make-room") {
		t.Fatalf("%q", got)
	}
	// Exactly 80% is not over it.
	out.Reset()
	sayEtcdSize([]etcdstore.EndpointVersion{sizeVersion("https://e1:2379", 4*gib, 5*gib)}, "session store", &out, "port49d")
	if out.Len() != 0 {
		t.Fatalf("%q", out.String())
	}
}

// A member that did not answer, or an older one that reports no limit, is not
// guessed about: nothing is said for it.
func TestEtcdSizeSaysNothingForAMemberThatGaveNoLimit(t *testing.T) {
	var out bytes.Buffer
	sayEtcdSize([]etcdstore.EndpointVersion{{Endpoint: "https://e1:2379", Err: errors.New("deadline")},
		{Endpoint: "https://e2:2379", Version: "3.5.9", DBSize: 1 * gib}}, "session store", &out, "port49d")
	if out.Len() != 0 {
		t.Fatalf("%q", out.String())
	}
}

// A member that is both on the default and over 80% gets both causes, one line each.
func TestEtcdSizeSaysEachCauseOnce(t *testing.T) {
	var out bytes.Buffer
	sayEtcdSize([]etcdstore.EndpointVersion{sizeVersion("https://e1:2379", 2*gib-1<<20, 2*gib)}, "directory store", &out, "port49-broker")
	if strings.Count(out.String(), "\n") != 2 || !strings.HasPrefix(out.String(), "port49-broker: directory store: ") {
		t.Fatalf("%q", out.String())
	}
}

// A server start on etcd says the size warning once beside the floor line, and the start goes on: the
// listeners open. An embedded etcd with no quota set answers the 2 GiB default.
func TestAStartOnEtcdWarnsOfItsDefaultSizeLimit(t *testing.T) {
	cfgPath, _ := etcdSplit(t)
	out := captureStderr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfgPath) }()
	defer func() {
		cancel()
		<-done
	}()
	waitForCount(t, out, "port49d: listening on ", 1)
	got := out.String()
	if n := strings.Count(got, "has a 2 GiB size limit, etcd's default"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, got)
	}
	if !strings.Contains(got, "refuses every write") || strings.Contains(got, "80%") {
		t.Fatalf("%s", got)
	}
}

// An etcd before 3.6 reports its size and no limit. Over 80% of the 2 GiB it most likely has, one line says so;
// below that, or when nothing is known about the size, it says nothing.
func TestAnOlderEtcdIsJudgedBySizeAgainstTheDefault(t *testing.T) {
	old := func(ep string, size int64) etcdstore.EndpointVersion {
		return etcdstore.EndpointVersion{Endpoint: ep, Version: "3.5.9", DBSize: size}
	}
	var out bytes.Buffer
	sayEtcdSize([]etcdstore.EndpointVersion{old("https://e1:2379", 1<<30), old("https://e2:2379", 2*gib-1<<20),
		old("https://e3:2379", 2*gib-1<<20), {Endpoint: "https://e4:2379", Err: errors.New("deadline")}}, "session store", &out, "port49d")
	got := out.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "https://e2:2379 holds 2.0 GiB, https://e3:2379 holds 2.0 GiB") ||
		strings.Contains(got, "e1") || strings.Contains(got, "e4") || !strings.Contains(got, "does not report its own limit") ||
		!strings.Contains(got, "2 GiB default size limit") || !strings.Contains(got, "if the database is under 80% of that limit, there is nothing to do") || strings.Contains(got, " now") || strings.Index(got, "Check --quota") > strings.Index(got, "Set it on every member") ||
		strings.Contains(got, "of its limit") || !strings.Contains(got, "--quota-backend-bytes") ||
		!strings.Contains(got, "refuses every write") || !strings.Contains(got, "compact and defragment") || !strings.Contains(got, storesPage+"#etcd-make-room") {
		t.Fatalf("%q", got)
	}
	out.Reset()
	sayEtcdSize([]etcdstore.EndpointVersion{old("https://e1:2379", 1<<30), old("https://e2:2379", 0)}, "session store", &out, "port49d")
	if out.Len() != 0 {
		t.Fatalf("%q", out.String())
	}
}

// A member with quotas switched off reports a negative limit. Only exactly 0 is "not reported"; a negative
// limit is silent whatever the size.
func TestANegativeEtcdLimitIsSilent(t *testing.T) {
	var out bytes.Buffer
	sayEtcdSize([]etcdstore.EndpointVersion{{Endpoint: "https://e1:2379", Version: "3.6.15", DBSize: 2 * gib, Quota: -1}},
		"session store", &out, "port49d")
	if out.Len() != 0 {
		t.Fatalf("%q", out.String())
	}
}

// The 80% is pinned from both sides for the ordinary check and the old-etcd one: 79% and a few bytes under
// 80% say nothing, 81% says it.
func TestTheEightyPercentLineIsPinned(t *testing.T) {
	for _, c := range []struct {
		name  string
		quota int64
	}{{"reported", 5 * gib}, {"not reported", 0}} {
		base := 5 * gib
		if c.quota == 0 {
			base = 2 * gib
		}
		for pct, want := range map[int64]bool{79: false, 80: false, 81: true} {
			var out bytes.Buffer
			sayEtcdSize([]etcdstore.EndpointVersion{{Endpoint: "https://e1:2379", Version: "3.6.15",
				DBSize: base / 100 * pct, Quota: c.quota}}, "session store", &out, "port49d")
			// 5 GiB reported is not the default, so only the size line can be said.
			if (out.Len() > 0) != want {
				t.Errorf("%s at %d%%: said %q, want said %v", c.name, pct, out.String(), want)
			}
		}
	}
}
