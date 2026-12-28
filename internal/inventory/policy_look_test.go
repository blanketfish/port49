package inventory

import (
	"context"
	"errors"
	"os"
	"testing"
)

// An edit of the policy starts one sync, once the file has settled, and none for a policy that a sync has read already.
func TestAnEditedPolicyIsSeenOnceItHasSettled(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(1))
	look := func(want bool, when string) {
		t.Helper()
		if got := rig.s.PolicyChanged(); got != want {
			t.Fatalf("%s: %v", when, got)
		}
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(rig.s.PolicyFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rig.sync(t)
	look(false, "no edit")
	look(false, "no edit")
	write(syncPolicy + "\n# one")
	look(false, "the first look at an edit")
	write(syncPolicy + "\n# one and two")
	look(false, "still being written")
	look(true, "settled")
	rig.sync(t)
	look(false, "after its sync")
	write("not: [a policy")
	look(false, "a broken one")
	look(true, "a broken one, which the sync says")
	rig.sync(t)
	look(false, "the broken one again")
	if err := os.Remove(rig.s.PolicyFile); err != nil {
		t.Fatal(err)
	}
	look(false, "gone, perhaps for a moment")
	look(false, "gone")
}

// An edit of the policy changes no device, so its sync judges the last reads again, and works while the source is down. A source
// with no read since the start is asked.
func TestAnEditedPolicyNeedsNoSource(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(2))
	if res := rig.s.Sync(context.Background(), "policy", LastReads); res.Outcome != "published" || rig.src.reads != 1 {
		t.Fatalf("before any read: %+v after %d reads", res, rig.src.reads)
	}
	rig.src.err = errors.New("down")
	if err := os.WriteFile(rig.s.PolicyFile, []byte(syncPolicy+"\n# edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := rig.s.Sync(context.Background(), "policy", LastReads); res.Outcome != "published" || res.Sequence != 2 || rig.src.reads != 1 {
		t.Fatalf("%+v after %d reads", res, rig.src.reads)
	}
}
