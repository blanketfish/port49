package synccmd

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/termstyle"
)

func TestPrintResultSaysWhenNobodyCanLogInToADeviceAnyMore(t *testing.T) {
	for _, dry := range []bool{false, true} {
		var out bytes.Buffer
		res := inventory.Result{Outcome: "published", Sequence: 2, Bundle: "sha256:abc", Summary: "1 changed", DryRun: dry,
			NoAccess: []string{"mx1"}}
		if code := PrintResult(&out, res, false); code != 0 ||
			!strings.Contains(out.String(), "! nobody can log in to mx1 any more: no scope with a grant selects it now") {
			t.Fatalf("dry run %v, exit %d:\n%s", dry, code, out.String())
		}
	}
	var out bytes.Buffer
	PrintResult(&out, inventory.Result{Outcome: "published", Sequence: 2, Bundle: "sha256:abc", Summary: "1 changed"}, false)
	if strings.Contains(out.String(), "nobody can log in") {
		t.Fatalf("a sync that left nobody without a grant said it:\n%s", out.String())
	}
}

func TestADryRunPrintsWhatTheSourcesWouldSay(t *testing.T) {
	for _, outcome := range []string{"published", "unchanged"} {
		res := inventory.Result{Outcome: outcome, DryRun: true, Summary: "s", SourceNotes: []string{"source a: the name \"dc1\" is used by 2 locations"}}
		var out strings.Builder
		PrintResult(&out, res, false)
		if n := strings.Count(out.String(), "  source a: the name \"dc1\" is used by 2 locations\n"); n != 1 {
			t.Errorf("%s: %q", outcome, out.String())
		}
	}
}

func TestAFailedDryRunStillSaysWhichTagIsInForce(t *testing.T) {
	var out bytes.Buffer
	res := inventory.Result{Outcome: "failed", DryRun: true, Reason: "no device",
		Filters: []string{`source nb reads the devices that have the tag "port49" (the default; filter.tags changes it)`}}
	PrintResult(&out, res, false)
	if !strings.HasPrefix(out.String(), `source nb reads the devices that have the tag "port49" (the default`) {
		t.Fatalf("%s", out.String())
	}
}

func removal(name, source, how string) inventory.HeldRemoval {
	return inventory.HeldRemoval{Device: name, Source: source, Reasons: []string{how}, Why: []string{map[string]string{"removed": "no longer in " + source}[how]}, Note: inventory.NoteOver, Platform: "arista_eos", Addresses: "10.5.0." + strings.TrimPrefix(name, "leaf-")}
}

func waiting(n int) inventory.Result {
	res := inventory.Result{Outcome: "published", Sequence: 43, Bundle: "sha256:abc", Summary: "1 changed", HeldID: "3f2a9c01d4e5b678",
		RemovalLimit: 10, SourceDevices: map[string]int{"netbox": 14}}
	for i := 1; i <= n; i++ {
		res.HeldRemovals = append(res.HeldRemovals, removal(fmt.Sprintf("leaf-%d", i), "netbox", "removed"))
	}
	return res
}

// Three removals wait: the list, why, and what to do, in the command's own name.
func TestThreeRemovalsThatWaitArePrintedWithWhatToDo(t *testing.T) {
	var out bytes.Buffer
	res := waiting(2)
	res.Held = []inventory.HeldChange{{Device: "leaf-11", From: "room", To: "core"}}
	for _, name := range []string{"port49 inventory sync", "port49-inventory sync"} {
		out.Reset()
		if code := PrintResultAs(&out, res, false, name, termstyle.Style{}); code != 0 {
			t.Fatalf("a plain sync that leaves something waiting is 0, not %d", code)
		}
		for _, want := range []string{
			"\nWaiting for approval: 3 devices\n",
			"  remove  leaf-1   arista_eos  10.5.0.1  no longer in netbox\n",
			"  remove  leaf-2   arista_eos  10.5.0.2  no longer in netbox\n",
			"  change  leaf-11  ",
			"2 of 14 devices of netbox would be gone within an hour; 0 are gone already. port49 removes at most 10% without asking.\n",
			"Until someone approves, these devices stay as they were, and logins on them go on.\n",
			"A device with another TACACS+ key or transport can't log in after you approve, until you change it.\n",
			"Right?         " + name + " --approve 3f2a9c01d4e5b678\n",
			"Only one?      Add --device leaf-1. A stolen device goes out at once that way.\n",
			"Not planned?   Undo it in netbox. The next sync clears it.\n",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: want %q in:\n%s", name, want, out.String())
			}
		}
		if other := map[string]string{"port49 inventory sync": "port49-inventory", "port49-inventory sync": "port49 inventory"}[name]; strings.Contains(out.String(), other) {
			t.Errorf("%s names the other program:\n%s", name, out.String())
		}
	}
}

// A plain sync lists ten and the count of the rest; a dry run lists every one and the count again below the list, and exits 1.
func TestLongListsAreCutInAPlainSyncAndWholeInADryRun(t *testing.T) {
	res := waiting(300)
	var out bytes.Buffer
	PrintResultAs(&out, res, false, "port49 inventory sync", termstyle.Style{})
	if n := strings.Count(out.String(), "  remove  "); n != waitingLines || !strings.Contains(out.String(), "  ... and 290 more. To see all: port49 inventory sync --dry-run\n") {
		t.Errorf("%d lines:\n%s", n, out.String())
	}
	out.Reset()
	res.DryRun = true
	code := PrintResultAs(&out, res, false, "port49 inventory sync", termstyle.Style{})
	if n := strings.Count(out.String(), "  remove  "); n != 300 || code != 1 ||
		!strings.Contains(out.String(), "300 devices: 300 from netbox. By platform: arista_eos 300\n") {
		t.Errorf("%d lines, exit %d", n, code)
	}
}

// From half of a source on, the person is told to check the source first; under half, not.
func TestHalfOfASourceIsSaidAndLessIsNot(t *testing.T) {
	var out bytes.Buffer
	res := waiting(7)
	PrintResultAs(&out, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(out.String(), "This is 7 of the 14 devices of netbox. A token that lost a permission, or a wrong filter, looks the same. Check in netbox first.\n") {
		t.Errorf("%s", out.String())
	}
	out.Reset()
	PrintResultAs(&out, waiting(6), false, "port49-inventory sync", termstyle.Style{})
	if strings.Contains(out.String(), "A token that lost") {
		t.Errorf("%s", out.String())
	}
}

// What an approval did, and a device that is back.
func TestAnApprovalSaysWhatWentAndWhatIsBack(t *testing.T) {
	res := inventory.Result{Outcome: "published", Sequence: 44, Bundle: "sha256:abc", Summary: "x",
		ApprovedRemovals: []inventory.HeldRemoval{removal("leaf-07", "netbox", "removed"), removal("leaf-08", "netbox", "removed")}, Back: []string{"leaf-09"}}
	var out bytes.Buffer
	PrintResultAs(&out, res, false, "port49 inventory sync", termstyle.Style{})
	for _, want := range []string{"Approved: 2 devices\n", "  removed  leaf-07, leaf-08\n", "leaf-09 is back in its source, so it stays.\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("want %q in:\n%s", want, out.String())
		}
	}
}

// Color only where the style has it, and the words are the same; the service's own strings never carry an escape sequence through.
func TestNoColorInAPipeAndNoEscapeFromADeviceName(t *testing.T) {
	res := waiting(1)
	res.HeldRemovals[0].Device = "leaf-1\x1b[31m"
	var plain, color bytes.Buffer
	PrintResultAs(&plain, res, false, "port49 inventory sync", termstyle.Style{})
	PrintResultAs(&color, res, false, "port49 inventory sync", termstyle.Style{Terminal: true, Color: true})
	if strings.Contains(plain.String(), "\x1b") {
		t.Errorf("an escape in a pipe:\n%q", plain.String())
	}
	if !strings.Contains(color.String(), "\x1b[1m") || strings.Count(color.String(), "\x1b[31m") != 0 {
		t.Errorf("color:\n%q", color.String())
	}
}

// A dry run with only removals waiting exits 1; "nothing waits any more" does not.
func TestExitCodesForWhatWaits(t *testing.T) {
	res := waiting(3)
	if Code(res) != 0 {
		t.Errorf("a plain sync that leaves removals waiting")
	}
	res.DryRun = true
	if Code(res) != 1 {
		t.Errorf("a dry run with removals waiting")
	}
	res.HeldRemovals = nil
	if Code(res) != 0 {
		t.Errorf("a dry run with nothing waiting")
	}
}

func TestAllowChangesIsAnUnknownFlag(t *testing.T) {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	Register(fs)
	if err := fs.Parse([]string{"--allow-changes", "3f2a9c01d4e5b678"}); err == nil {
		t.Fatal("--allow-changes is still a flag")
	}
}

// An ID from port49d is not one of the service's: the command says where it belongs.
func TestAnIDFromPort49dSaysWhereItBelongs(t *testing.T) {
	f := &Flags{allow: "3f2a9c01d4e5b678"}
	var out, errOut bytes.Buffer
	code := f.RunWith(func(context.Context) (inventory.Result, error) { return inventory.Result{}, inventory.ErrUnknownChange },
		"port49 inventory sync", "after", &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "An ID from port49d is for inventory.approve_changes in port49d.yaml, not for this command") {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
}

func TestAnApprovalOfDevicesThatAreGoneSaysSoAndExits0(t *testing.T) {
	waiting := inventory.Result{Outcome: "unchanged", Sequence: 5, Approval: inventory.ApprovalGone, Approving: "2268dfe1b8b58cba", ApprovingDevices: 2,
		HeldID: "83a94fbb50416621", RemovalLimit: 2, SourceDevices: map[string]int{"lab": 118},
		HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-113", Source: "lab", Reasons: []string{"removed"}, Platform: "arista_eos"}}}
	var b bytes.Buffer
	code := PrintResultAs(&b, waiting, false, "port49-inventory sync", termstyle.Style{})
	first, _, _ := strings.Cut(b.String(), "\n")
	if code != 0 || first != "The 2 devices on list 2268dfe1b8b58cba are already gone, so there was nothing left to approve. Another list waits:" ||
		!strings.Contains(b.String(), "--approve 83a94fbb50416621") {
		t.Errorf("exit %d:\n%s", code, b.String())
	}
	b.Reset()
	none := inventory.Result{Outcome: "unchanged", Sequence: 5, Approval: inventory.ApprovalGone, Approving: "2268dfe1b8b58cba", ApprovingDevices: 1}
	code = PrintResultAs(&b, none, false, "port49-inventory sync", termstyle.Style{})
	if code != 0 || !strings.HasPrefix(b.String(), "Already approved: the device on list 2268dfe1b8b58cba is already gone, so there was nothing left to approve.\n") {
		t.Errorf("exit %d:\n%s", code, b.String())
	}
	b.Reset()
	if code = PrintResultAs(&b, inventory.Result{Outcome: "published", Approval: inventory.ApprovalDone, Approving: "x"}, false, "x", termstyle.Style{}); code != 0 ||
		strings.Contains(b.String(), "already gone") || strings.Contains(b.String(), "list changed") {
		t.Errorf("exit %d:\n%s", code, b.String())
	}
}

func TestAnApprovalOfAListThatChangedExits1AndSaysSo(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", Sequence: 5, Approval: inventory.ApprovalChanged, Approving: "2268dfe1b8b58cba", ApprovingDevices: 3,
		HeldID: "83a94fbb50416621", RemovalLimit: 2, HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-01", Source: "lab", Reasons: []string{"refused"}, Platform: "arista_eos"}}}
	var b bytes.Buffer
	code := PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if code != 1 || !strings.HasPrefix(b.String(), "The list changed since you looked, so nothing was approved.") {
		t.Errorf("exit %d:\n%s", code, b.String())
	}
	f := &Flags{allow: "2268dfe1b8b58cba", asJSON: true}
	var out, errOut bytes.Buffer
	if code := f.RunWith(func(context.Context) (inventory.Result, error) { return res, nil }, "port49-inventory sync", "", &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), `"approval":"list_changed"`) {
		t.Errorf("json: exit %d: %s", code, out.String())
	}
	gone := res
	gone.Approval = inventory.ApprovalGone
	out.Reset()
	if code := f.RunWith(func(context.Context) (inventory.Result, error) { return gone, nil }, "port49-inventory sync", "", &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), `"approval":"nothing_left"`) {
		t.Errorf("json: exit %d: %s", code, out.String())
	}
}

func TestWaitingDevicesSayWhatPort49WouldDoAndWhy(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", Sequence: 5, HeldID: "83a94fbb50416621", RemovalLimit: 2, SourceDevices: map[string]int{"lab": 100},
		HeldRemovals: []inventory.HeldRemoval{
			{Device: "leaf-01", Source: "lab", Reasons: []string{inventory.AttributeLost}, Platform: "arista_eos", Why: []string{"3 of 10 devices of lab lost site, which scope guarded names"}, Note: inventory.NoteOver},
			{Device: "leaf-02", Source: "lab", Reasons: []string{"refused"}, Why: []string{"it has no key"}, Platform: "arista_eos", Note: inventory.NoteOver},
			{Device: "leaf-03", Source: "lab", Reasons: []string{"removed"}, Why: []string{"no longer in lab"}, Platform: "arista_eos", Note: inventory.NoteUnseen},
		},
		Held: []inventory.HeldChange{{Device: "leaf-04", From: "key core", To: "key lab_key"}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	for _, want := range []string{"Waiting for approval: 4 devices", "  change          leaf-04", "  lost attribute  leaf-01", "  refuse          leaf-02", "  remove          leaf-03",
		"3 of 10 devices of lab lost site, which scope guarded names", "it came up while someone approved another list, and goes with the next sync if it is under the limit (2%)"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %q in:\n%s", want, b.String())
		}
	}
	b.Reset()
	only := res
	only.HeldRemovals = res.HeldRemovals[2:]
	only.Held = nil
	PrintResultAs(&b, only, false, "port49-inventory sync", termstyle.Style{})
	if strings.Contains(b.String(), "removes at most 2%") {
		t.Errorf("a device that waits only for not being seen is not over the limit:\n%s", b.String())
	}
}

func TestAWaitingPlatformChangeShowsOldAndNewAndSaysWhatApprovalDoes(t *testing.T) {
	why := "12 of 50 devices of source lab would get another platform: 11 to arista_eos, 1 to juniper_junos (leaf-07)"
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, SourceDevices: map[string]int{"lab": 50},
		LossHours: map[string]inventory.HourCount{"lab": {Would: 12, Size: 50}},
		HeldRemovals: []inventory.HeldRemoval{
			{Device: "leaf-01", Source: "lab", Reasons: []string{inventory.PlatformChanged}, Why: []string{why}, Platform: "cisco_nxos", PlatformNow: "arista_eos", Note: inventory.NoteOver},
			{Device: "leaf-07", Source: "lab", Reasons: []string{inventory.PlatformChanged}, Why: []string{why}, Platform: "cisco_nxos", PlatformNow: "juniper_junos", Note: inventory.NoteOver}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49 inventory sync", termstyle.Style{})
	for _, want := range []string{"  platform  leaf-01  cisco_nxos → arista_eos", "  platform  leaf-07  cisco_nxos → juniper_junos", why,
		"12 of 50 devices of lab would get another platform; 0 did already within the hour. port49 lets at most 10% of them do so without asking.",
		"After you approve, port49 answers each by its new platform: other privilege levels and commands, and logins may be refused.",
		"Undo it in lab, or in platform_aliases in port49-inventory.yaml.", "--approve 83a94fbb50416621"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %q in:\n%s", want, b.String())
		}
	}
	for _, not := range []string{"A token that lost a permission", "can't log in after you approve"} {
		if strings.Contains(b.String(), not) {
			t.Errorf("a list of platforms only does not say %q:\n%s", not, b.String())
		}
	}
}

func TestAWaitingRemovalShowsTheKeyOrAddressThatAnApprovalLetsThrough(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, SourceDevices: map[string]int{"lab": 10},
		HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-01", Source: "lab", Reasons: []string{"no_login"}, Platform: "arista_eos", Change: "address 10.0.0.1 → 10.9.0.1"}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "approving it also gives it address 10.0.0.1 → 10.9.0.1") {
		t.Errorf("%s", b.String())
	}
}

func TestTheLimitLineHasTheHoursNumbersAndEachOtherCauseItsOwn(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, SourceDevices: map[string]int{"a": 91},
		RemovalHours: map[string]inventory.HourCount{"a": {Would: 11, Gone: 9, Size: 100}},
		HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-01", Source: "a", Reasons: []string{"removed"}, Note: inventory.NoteOver},
			{Device: "leaf-02", Source: "a", Reasons: []string{"removed"}, Note: inventory.NoteWaited}, {Device: "leaf-03", Source: "a", Reasons: []string{"removed"}, Note: inventory.NoteNoRecord}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	for _, want := range []string{"11 of 100 devices of a would be gone within an hour; 9 are gone already. port49 removes at most 10% without asking.",
		"Some of them waited at an earlier sync", "no record of the last hour, so every removal waits for an hour"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %q in:\n%s", want, b.String())
		}
	}
}

// A device with several reasons is one row with its first reason first and the others after it, the columns are as wide as the longest word,
// and "undo it" names the source that has to change: the new one for a device that moved.
func TestADeviceWithSeveralReasonsIsOneRowAndUndoNamesTheRightSource(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, SourceDevices: map[string]int{"old": 20, "new": 20},
		HeldRemovals: []inventory.HeldRemoval{
			{Device: "leaf-01", Source: "old", To: "new", Reasons: []string{"no_login", "attribute_lost", "moved", "address"}, Platform: "arista_eos", Addresses: "10.0.0.1",
				Why:    []string{"nobody could log in to it any more", "3 of 20 devices of source old lost site", "from new, was in old", "another address: 10.0.0.1 → 10.9.0.1"},
				Change: "address 10.0.0.1 → 10.9.0.1", Note: inventory.NoteMoved},
			{Device: "leaf-02", Source: "old", Reasons: []string{"removed"}, Platform: "arista_eos", Addresses: "10.0.0.2", Why: []string{"no longer in old"}, Note: inventory.NoteWaited},
		}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	out := b.String()
	for _, want := range []string{"Waiting for approval: 2 devices", "  move    leaf-01  arista_eos  10.0.0.1  nobody could log in to it any more; lost an attribute that the policy uses; from new, was in old; approving it also gives it address 10.0.0.1 → 10.9.0.1",
		"  remove  leaf-02  arista_eos  10.0.0.2  no longer in old; waited at an earlier sync, and still waits", "Not planned?   Undo it in new and old. The next sync clears it."} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "leaf-01") != 2 { // the row and "Only one?"
		t.Errorf("leaf-01 more than once:\n%s", out)
	}
}

// What an approval says: each device once, and "change the device now" only for the change of an entry that went through, which is the
// only kind the result holds.
func TestAnApprovalPrintsEachDeviceOnceAndTheChangeOnlyForWhatWentThrough(t *testing.T) {
	res := inventory.Result{Outcome: "published", Sequence: 9, Bundle: "sha256:abc", Approval: inventory.ApprovalDone, Approving: "83a94fbb50416621",
		ApprovedRemovals: []inventory.HeldRemoval{
			{Device: "leaf-01", Source: "a", To: "b", Reasons: []string{"no_login", "moved", "address"}, Change: "address 10.0.0.1 → 10.9.0.1"},
			{Device: "leaf-02", Source: "a", Reasons: []string{"removed"}}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	out := b.String()
	for _, want := range []string{"Approved: 2 devices", "  moved    leaf-01", "  removed  leaf-02",
		"  changed  leaf-01\n", "One that sends from an address it loses can't log in after you approve, until you change it.\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "can't log in after you approve") != 1 || strings.Contains(out, "leaf-02\n  ") && strings.Contains(out, "changed  leaf-02") {
		t.Errorf("only leaf-01 has a change, and the sentence is said once:\n%s", out)
	}
	res.ApprovedRemovals[0].Change = ""
	b.Reset()
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if strings.Contains(b.String(), "can't log in after you approve") {
		t.Errorf("no change in force, none to make:\n%s", b.String())
	}
}

// The lost attributes have their own line, with their own numbers.
func TestTheLimitLineOfLostAttributesHasItsOwnNumbers(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, SourceDevices: map[string]int{"a": 100},
		RemovalHours: map[string]inventory.HourCount{"a": {Would: 3, Gone: 1, Size: 100}},
		LossHours:    map[string]inventory.HourCount{"a": {Would: 21, Gone: 10, Size: 100}},
		HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-01", Source: "a", Reasons: []string{"attribute_lost"}, Why: []string{"x"}, Note: inventory.NoteOver}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "21 of 100 devices of a would lose an attribute that your policy uses; 10 lost one already within the hour.") ||
		strings.Contains(b.String(), "would be gone within an hour") {
		t.Errorf("%s", b.String())
	}
}

// The answer of the service as JSON is what a command prints: 8 of 100 lost an attribute, then 5 more (the inventory package tests that a
// real sync's answer has these numbers in this shape).
func TestTheLimitLineOfLostAttributesReadsTheNumbersFromTheServicesAnswer(t *testing.T) {
	var res inventory.Result
	answer := `{"outcome":"published","approve_id":"02d5f44f220393a5","removal_limit":10,"source_devices":{"a":100},
		"loss_hour":{"a":{"would_be_gone":13,"gone_already":8,"size":100}},
		"held_removals":[{"device":"leaf-09","source":"a","reasons":["attribute_lost"],"platform":"arista_eos","addresses":"10.0.0.9",
		"why":["5 of 100 devices of source a lost an attribute that the policy uses; 8 lost one already within the hour"],"note":"over_limit"}]}`
	if err := json.Unmarshal([]byte(answer), &res); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "13 of 100 devices of a would lose an attribute that your policy uses; 8 lost one already within the hour.") {
		t.Errorf("%s", b.String())
	}
}

// At a later sync the hour's numbers that the entries began to wait with stand once below the list, and not in every row.
func TestTheHoursNumbersOfALaterSyncStandOnceBelowTheListAndNotInEveryRow(t *testing.T) {
	why := "no longer in a (12 of 100 devices of a would be gone within an hour; 9 are gone already)"
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, SourceDevices: map[string]int{"a": 100},
		HeldRemovals: []inventory.HeldRemoval{
			{Device: "leaf-01", Source: "a", Reasons: []string{"removed"}, Why: []string{why}, Note: inventory.NoteWaited},
			{Device: "leaf-02", Source: "a", Reasons: []string{"removed"}, Why: []string{why}, Note: inventory.NoteWaited}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if n := strings.Count(b.String(), "12 of 100 devices of a would be gone within an hour; 9 are gone already"); n != 1 ||
		!strings.Contains(b.String(), "When they began to wait: 12 of 100") {
		t.Errorf("%d times:\n%s", n, b.String())
	}
}

// A change that waits beside the entries has its source to undo in as well, and a list of moved devices has no stolen device to approve
// alone.
func TestUndoNamesTheSourceOfAChangeBesideTheEntriesAndAMoveHasNoStolenDevice(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, ChangeLimit: 3,
		Held:        []inventory.HeldChange{{Device: "leaf-09", From: "key x", To: "key y"}},
		HeldSources: map[string]string{"leaf-09": "netbox"},
		HeldRemovals: []inventory.HeldRemoval{{Device: "spine-01", Source: "b", To: "a", Reasons: []string{"moved", "address"}, Why: []string{"x", "y"},
			Note: inventory.NoteMoved}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	out := b.String()
	if !strings.Contains(out, "Undo it in a and netbox.") || strings.Contains(out, "stolen") {
		t.Errorf("%s", out)
	}
	res.HeldRemovals = append(res.HeldRemovals, removal("leaf-02", "a", "removed"))
	b.Reset()
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "A stolen device goes out at once that way.") {
		t.Errorf("%s", b.String())
	}
}

// A device that waits with its entry because its own change waits says so in its row.
func TestADeviceThatWaitsWithItsChangeSaysWhyInItsRow(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, ChangeLimit: 3,
		HeldRemovals: []inventory.HeldRemoval{{Device: "d-05", Source: "a", Reasons: []string{"no_login"}, Why: []string{"nobody could log in"}, Change: "key room → key net10",
			Note: inventory.NoteChange, Held: "its key change is over the limit of 3 an hour (safety.max_connection_changes)"}}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	for _, want := range []string{"its key change is over the limit of 3 an hour", "approving it also gives it key room → key net10"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("want %q in:\n%s", want, b.String())
		}
	}
}

// The flags that a message prints are the flags of the command: parsed by it, they name each device once.
func TestTheDeviceFlagsThatAMessagePrintsAreParsedByTheCommand(t *testing.T) {
	names := []string{"spine-01", "spine-02", "spine-03"}
	fs := flag.NewFlagSet("port49-inventory sync", flag.ContinueOnError)
	f := Register(fs)
	args := append([]string{"--approve", "0123456789abcdef"}, strings.Fields(inventory.DeviceFlags(names))...)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || !slices.Equal(f.devices, names) || f.Wrong(fs) != "" {
		t.Fatalf("%v: %v %v %q", args, err, f.devices, f.Wrong(fs))
	}
	// The line below the list: "Add --device NAME."
	fs = flag.NewFlagSet("port49-inventory sync", flag.ContinueOnError)
	f = Register(fs)
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, HeldRemovals: []inventory.HeldRemoval{removal("leaf-02", "a", "removed")}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	line := ""
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, "Only one?") {
			line = l
		}
	}
	i := strings.Index(line, "--device ")
	if i < 0 {
		t.Fatalf("%s", b.String())
	}
	if err := fs.Parse(append([]string{"--approve", "83a94fbb50416621"}, strings.Fields(strings.TrimSuffix(strings.Fields(line[i:])[0]+" "+strings.Fields(line[i:])[1], "."))...)); err != nil ||
		!slices.Equal(f.devices, []string{"leaf-02"}) {
		t.Fatalf("%q: %v %v", line, err, f.devices)
	}
}

// Only changes wait: the line says which source to undo them in, as it does for entries.
func TestUndoNamesTheSourceWhenOnlyChangesWait(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", ChangeLimit: 3,
		Held:        []inventory.HeldChange{{Device: "leaf-09", From: "key x", To: "key y"}},
		HeldSources: map[string]string{"leaf-09": "netbox"}}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "Undo it in netbox. The next sync clears it.") {
		t.Fatalf("%s", b.String())
	}
	res.HeldSources = nil
	b.Reset()
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "Undo it in your source of truth.") {
		t.Fatalf("%s", b.String())
	}
}

// A dry run of an edited port49-inventory.yaml says so before anything else, in the text and nowhere in a plain sync.
func TestADryRunOfAnEditedFileSaysSoFirst(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", DryRun: true, Sequence: 5,
		ConfigChanged: "port49-inventory.yaml or a secret it names has changed since the service started; this is what it would do after a restart", ConfigEdited: true}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	first, _, _ := strings.Cut(b.String(), "\n")
	if first != res.ConfigChanged+"." {
		t.Fatalf("%s", b.String())
	}
	res.ConfigChanged = ""
	b.Reset()
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if strings.Contains(b.String(), "has changed") {
		t.Fatalf("%s", b.String())
	}
}

// With an edited file the output does not offer an approval that the running service would judge with the old file.
func TestADryRunOfAnEditedFileOffersNoApproveLine(t *testing.T) {
	res := inventory.Result{Outcome: "unchanged", DryRun: true, Sequence: 5, HeldID: "0123456789abcdef", RemovalLimit: 2, SourceDevices: map[string]int{"a": 100},
		Held:          []inventory.HeldChange{{Device: "sw1", From: "key x", To: "key y"}},
		ConfigChanged: "port49-inventory.yaml or a secret it names has changed since the service started; this is what it would do after a restart", ConfigEdited: true}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	out := b.String()
	if strings.Contains(out, "--approve 0123456789abcdef") || !strings.Contains(out, "Right?         Restart the service, then run the dry run again for an ID.") {
		t.Fatalf("%s", out)
	}
	// The cause can be the edited file itself, and the next sync of the running service clears nothing that only this dry run found.
	if !strings.Contains(out, "Not planned?   Undo it in port49-inventory.yaml or in ") || !strings.Contains(out, ", then run the dry run again.") ||
		strings.Contains(out, "The next sync clears it.") {
		t.Fatalf("%s", out)
	}
	res.ConfigChanged, res.ConfigEdited = "", false
	b.Reset()
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "port49-inventory sync --approve 0123456789abcdef") || strings.Contains(b.String(), "Restart the service") ||
		!strings.Contains(b.String(), "The next sync clears it.") {
		t.Fatalf("%s", b.String())
	}
}

// fakeService answers Start with a run that is done after `polls` questions, and records what it was asked.
type fakeService struct {
	waiting  inventory.Waiting
	waitErr  error
	started  []inventory.RunRequest
	polls    int
	asked    int
	result   inventory.Result
	runError string
}

func (f *fakeService) Start(_ context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	f.started = append(f.started, req)
	return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunWaiting}, nil
}

func (f *fakeService) State(context.Context, string) (inventory.RunState, error) {
	f.asked++
	if f.asked < f.polls {
		return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunWaiting}, nil
	}
	if f.runError != "" {
		return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunDone, Error: f.runError}, nil
	}
	return inventory.RunState{Run: "0123456789abcdef", State: inventory.RunDone, Result: &f.result}, nil
}

func (f *fakeService) Waiting(context.Context, string) (inventory.Waiting, error) {
	return f.waiting, f.waitErr
}

func quick(t *testing.T) {
	t.Helper()
	p, s := PollEvery, StillWaiting
	PollEvery, StillWaiting = time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { PollEvery, StillWaiting = p, s })
}

func runFlags(t *testing.T, svc Service, args ...string) (int, string, string) {
	t.Helper()
	quick(t)
	fs := flag.NewFlagSet("port49-inventory sync", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := Register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := f.Run(svc, "port49-inventory sync", "the log", &out, &errOut)
	return code, out.String(), errOut.String()
}

// The command starts the run once, asks about it until it is done, says once that it still waits, and prints the result.
func TestARunIsAskedAboutUntilItIsDone(t *testing.T) {
	svc := &fakeService{polls: 30, result: inventory.Result{Outcome: "unchanged", Sequence: 4}}
	code, out, errOut := runFlags(t, svc)
	if code != 0 || len(svc.started) != 1 || svc.asked != 30 || !strings.Contains(out, "unchanged: bundle 4 is current") ||
		strings.Count(errOut, "still waiting: another sync is running") != 1 {
		t.Fatalf("exit %d, started %d, asked %d\n%s\n%s", code, len(svc.started), svc.asked, out, errOut)
	}
}

// An approval prints the list first, sends the count of the devices it printed, and a device that is not on the list starts nothing.
func TestAnApprovalPrintsTheListAndSendsItsCount(t *testing.T) {
	list := inventory.Waiting{ID: "3f2a9c01d4e5b678", HeldRemovals: []inventory.HeldRemoval{
		{Device: "leaf-07", Platform: "arista_eos", Reasons: []string{"removed"}, Why: []string{"no longer in netbox"}},
		{Device: "leaf-08", Platform: "arista_eos", Reasons: []string{"removed"}, Why: []string{"no longer in netbox"}}},
		Held: []inventory.HeldChange{{Device: "leaf-11", From: "key a", To: "key b"}}}
	svc := &fakeService{waiting: list, polls: 1, result: inventory.Result{Outcome: "published", Sequence: 5}}
	code, out, _ := runFlags(t, svc, "--approve", list.ID)
	if code != 0 || len(svc.started) != 1 || svc.started[0].Approve == nil || svc.started[0].Approve.Count != 3 ||
		len(svc.started[0].Approve.Devices) != 0 || !strings.HasPrefix(out, "Approve list "+list.ID+": 3 devices\n") ||
		!strings.Contains(out, "leaf-07") || !strings.Contains(out, "leaf-11") {
		t.Fatalf("exit %d, started %+v\n%s", code, svc.started, out)
	}
	svc = &fakeService{waiting: list, polls: 1, result: inventory.Result{Outcome: "published", Sequence: 5}}
	code, out, _ = runFlags(t, svc, "--approve", list.ID, "--device", "leaf-08")
	if code != 0 || svc.started[0].Approve.Count != 1 || strings.Join(svc.started[0].Approve.Devices, ",") != "leaf-08" ||
		!strings.HasPrefix(out, "Approve list "+list.ID+": 1 device\n") || strings.Contains(out, "leaf-07") {
		t.Fatalf("exit %d, started %+v\n%s", code, svc.started, out)
	}
	svc = &fakeService{waiting: list}
	code, out, errOut := runFlags(t, svc, "--approve", list.ID, "--device", "leaf-70")
	if code != 1 || len(svc.started) != 0 || out != "" || !strings.Contains(errOut, "a device you named is not on list "+list.ID) {
		t.Fatalf("exit %d, started %d\n%s\n%s", code, len(svc.started), out, errOut)
	}
	svc = &fakeService{waitErr: inventory.ErrUnknownChange}
	code, out, errOut = runFlags(t, svc, "--approve", list.ID)
	if code != 1 || len(svc.started) != 0 || out != "" || !strings.Contains(errOut, "there is no list "+list.ID+" any more, so nothing was approved") {
		t.Fatalf("exit %d, started %d\n%s\n%s", code, len(svc.started), out, errOut)
	}
}

// A run that ends with a refusal says it in words.
func TestARunThatEndsInARefusalSaysWhy(t *testing.T) {
	for word, want := range map[string]string{"wrong_count": "has changed since it was shown, so nothing was approved",
		"unknown_list": "there is no list", "busy": "is busy with other syncs. Try again in a minute"} {
		svc := &fakeService{waiting: inventory.Waiting{ID: "3f2a9c01d4e5b678", Held: []inventory.HeldChange{{Device: "a"}}}, polls: 1, runError: word}
		code, _, errOut := runFlags(t, svc, "--approve", "3f2a9c01d4e5b678")
		if code != 1 || !strings.Contains(errOut, want) {
			t.Errorf("%s: exit %d: %s", word, code, errOut)
		}
	}
}

// slowService blocks one call until the command is stopped, as a person's Ctrl-C does.
type slowService struct {
	fakeService
	blockWaiting, blockStart, blockState bool
}

func (s *slowService) Start(ctx context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	if s.blockStart {
		<-ctx.Done()
		return inventory.RunState{}, ctx.Err()
	}
	return s.fakeService.Start(ctx, req)
}

func (s *slowService) State(ctx context.Context, run string) (inventory.RunState, error) {
	if s.blockState {
		<-ctx.Done()
		return inventory.RunState{}, ctx.Err()
	}
	return s.fakeService.State(ctx, run)
}

func (s *slowService) Waiting(ctx context.Context, id string) (inventory.Waiting, error) {
	if s.blockWaiting {
		<-ctx.Done()
		return inventory.Waiting{}, ctx.Err()
	}
	return s.fakeService.Waiting(ctx, id)
}

func runStopped(t *testing.T, svc Service, args ...string) (int, string, string) {
	t.Helper()
	quick(t)
	fs := flag.NewFlagSet("port49 inventory sync", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := Register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	f.Context = ctx
	time.AfterFunc(30*time.Millisecond, stop)
	var out, errOut bytes.Buffer
	code := f.Run(svc, "port49 inventory sync", "the log", &out, &errOut)
	return code, out.String(), errOut.String()
}

// Ctrl-C says only what is known: before anything was started, that nothing was; while the request was on its way, that it may have been;
// after the run began, that it goes on.
func TestCtrlCSaysOnlyWhatIsKnown(t *testing.T) {
	list := inventory.Waiting{ID: "3f2a9c01d4e5b678", HeldRemovals: []inventory.HeldRemoval{{Device: "leaf-07", Reasons: []string{"removed"}}}}
	for _, c := range []struct {
		name string
		svc  *slowService
		args []string
		want string
	}{
		{"reading the list", &slowService{fakeService: fakeService{waiting: list}, blockWaiting: true}, []string{"--approve", list.ID},
			"port49 inventory sync: stopped. No sync was asked for, and nothing was approved\n"},
		{"while the request is sent", &slowService{fakeService: fakeService{waiting: list}, blockStart: true}, []string{"--approve", list.ID},
			"port49 inventory sync: stopped while the request was being sent, so it may have started. See what waits: port49 inventory sync --dry-run\n"},
		{"after the run began", &slowService{fakeService: fakeService{waiting: list}, blockState: true}, nil,
			"port49 inventory sync: stopped. The sync goes on at port49-inventory. Run the command again to see the result\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, _, errOut := runStopped(t, c.svc, c.args...)
			if code != 130 || errOut != c.want {
				t.Fatalf("exit %d\n%q\nwant %q", code, errOut, c.want)
			}
		})
	}
}

// A device named twice is sent once, counted once, and printed once.
func TestADeviceNamedTwiceIsApprovedOnce(t *testing.T) {
	list := inventory.Waiting{ID: "3f2a9c01d4e5b678", HeldRemovals: []inventory.HeldRemoval{
		{Device: "leaf-01", Reasons: []string{"removed"}}, {Device: "leaf-02", Reasons: []string{"removed"}}}}
	svc := &fakeService{waiting: list, polls: 1, result: inventory.Result{Outcome: "published", Sequence: 5}}
	code, out, _ := runFlags(t, svc, "--approve", list.ID, "--device", "leaf-01", "--device", "leaf-01")
	if code != 0 || len(svc.started) != 1 || strings.Join(svc.started[0].Approve.Devices, ",") != "leaf-01" || svc.started[0].Approve.Count != 1 ||
		!strings.HasPrefix(out, "Approve list "+list.ID+": 1 device\n") {
		t.Fatalf("exit %d, started %+v\n%s", code, svc.started, out)
	}
}

// movedOut is the answer after the source old left port49-inventory.yaml, whose devices a and b give now.
func movedOut(sources []string, left map[string]int, waits ...inventory.HeldRemoval) inventory.Result {
	return inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", RemovalLimit: 10, SourceDevices: left, Sources: sources, HeldRemovals: waits}
}

func moved(name, from, to string) inventory.HeldRemoval {
	return inventory.HeldRemoval{Device: name, Source: from, To: to, Reasons: []string{"moved", "address"}, Why: []string{"from " + to + ", was in " + from, "another address: x → y"},
		Note: inventory.NoteMoved}
}

// No line sends anyone to a source that port49-inventory.yaml doesn't name any more: a moved device is undone where it is now, and a missing one is added
// in the sources that are there, all of them named.
func TestNoLineSendsAnyoneToASourceThatLeftTheFile(t *testing.T) {
	missing := func(name string) inventory.HeldRemoval {
		r := removal(name, "old", "removed")
		r.Why = []string{"no longer in old (3 of 20 devices of old would be gone within an hour; 0 are gone already)"}
		return r
	}
	for name, c := range map[string]struct {
		res         inventory.Result
		want, never []string
	}{
		"moved": {movedOut([]string{"a"}, map[string]int{"old": 1, "a": 19}, moved("leaf-01", "old", "a")),
			[]string{"Not planned?   Undo it in a. The next sync clears it.\n"}, []string{"Check in", "in old.", "isn't in"}},
		"missing, one source": {movedOut([]string{"a"}, map[string]int{"old": 1, "a": 19}, missing("leaf-02")),
			[]string{"  was in old", "Not planned?   old isn't in port49-inventory.yaml any more. To keep leaf-02, add it in a. The next sync then clears it.\n"},
			[]string{"Undo it", "Check in", "no longer in old"}},
		"missing, two sources": {movedOut([]string{"a", "b"}, map[string]int{"old": 5, "a": 19, "b": 3}, missing("leaf-02"), missing("leaf-03"), missing("leaf-04"), missing("leaf-05"), missing("leaf-06")),
			[]string{"To keep leaf-02, leaf-03, leaf-04 and 2 more, add them in a or b."}, []string{"Undo it", "Check in"}},
		"both": {movedOut([]string{"a", "b"}, map[string]int{"old": 2, "a": 19, "b": 3}, moved("leaf-01", "old", "a"), missing("leaf-02")),
			[]string{"Not planned?   Undo it in a. The next sync clears it.\n               old isn't in port49-inventory.yaml any more. To keep leaf-02, add it in a or b."}, []string{"Check in", "a and old"}},
		"most of them moved and changed, before the restart": {movedOut([]string{"a"}, map[string]int{"old": 3}, moved("leaf-01", "old", "a"), moved("leaf-02", "old", "a")),
			[]string{"This is 2 of the 3 devices of a and old. A token that lost a permission, or a wrong filter, looks the same. Check in a first.\n"}, []string{"Check in old"}},
		"most of them missing, after it": {movedOut([]string{"a", "b"}, map[string]int{"old": 2, "a": 1}, missing("leaf-01"), missing("leaf-02")),
			[]string{"This is 2 of the 3 devices of a, b and old.", "Check in a or b first.\n"}, []string{"Check in old"}},
		"the new source loses most of its devices, and one of the old one waits": {movedOut([]string{"a"}, map[string]int{"old": 100, "a": 10}, moved("leaf-01", "old", "a"),
			removal("spine-01", "a", "removed"), removal("spine-02", "a", "removed"), removal("spine-03", "a", "removed"), removal("spine-04", "a", "removed"),
			removal("spine-05", "a", "removed"), removal("spine-06", "a", "removed")),
			[]string{"This is 6 of the 10 devices of a. A token that lost a permission, or a wrong filter, looks the same. Check in a first.\n"}, []string{"a and old", "Check in old"}},
		"the source is still there": {movedOut([]string{"a", "old"}, map[string]int{"old": 20, "a": 1}, missing("leaf-02")),
			[]string{"no longer in old", "Not planned?   Undo it in old. The next sync clears it."}, []string{"isn't in"}},
		"a service that doesn't say its sources": {movedOut(nil, map[string]int{"old": 20}, missing("leaf-02")),
			[]string{"Not planned?   Undo it in old. The next sync clears it."}, []string{"isn't in"}},
	} {
		t.Run(name, func(t *testing.T) {
			var b bytes.Buffer
			PrintResultAs(&b, c.res, false, "port49-inventory sync", termstyle.Style{})
			for _, w := range c.want {
				if !strings.Contains(b.String(), w) {
					t.Errorf("want %q in:\n%s", w, b.String())
				}
			}
			for _, w := range c.never {
				if strings.Contains(b.String(), w) {
					t.Errorf("%q in:\n%s", w, b.String())
				}
			}
		})
	}
	// In a dry run of an edited file, the file itself can be what to undo.
	res := movedOut([]string{"a"}, map[string]int{"old": 20}, missing("leaf-02"))
	res.DryRun, res.ConfigEdited = true, true
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49-inventory sync", termstyle.Style{})
	if !strings.Contains(b.String(), "Not planned?   old isn't in port49-inventory.yaml any more. To keep leaf-02, add it in a, then run the dry run again.\n") {
		t.Errorf("%s", b.String())
	}
}

// The list shown before the touch says what the dry run says, row for row, since it is the last thing a person reads before they touch
// the key: a moved device, a missing one and a source that left the file are worded the same.
func TestTheListBeforeTheTouchSaysWhatTheDryRunSays(t *testing.T) {
	missing := func(name string) inventory.HeldRemoval {
		r := removal(name, "old", "removed")
		r.Why = []string{"no longer in old (3 of 20 devices of old would be gone within an hour; 0 are gone already)"}
		return r
	}
	unseen := removal("leaf-04", "a", "removed")
	unseen.Note = inventory.NoteUnseen
	for name, res := range map[string]inventory.Result{
		"a moved device":          movedOut([]string{"a"}, map[string]int{"old": 1, "a": 19}, moved("leaf-01", "old", "a")),
		"a missing device":        movedOut([]string{"a"}, map[string]int{"old": 1, "a": 19}, missing("leaf-02")),
		"a source that left":      movedOut([]string{"a", "b"}, map[string]int{"old": 2, "a": 19, "b": 3}, missing("leaf-02"), missing("leaf-03")),
		"one that came up unseen": movedOut([]string{"a"}, map[string]int{"a": 19}, unseen),
	} {
		t.Run(name, func(t *testing.T) {
			var dry, approving bytes.Buffer
			PrintResultAs(&dry, res, true, "port49 inventory sync", termstyle.Style{})
			wt := inventory.Waiting{ID: res.HeldID, HeldRemovals: res.HeldRemovals, Held: res.Held, Sources: res.Sources, RemovalLimit: res.RemovalLimit}
			PrintApproving(&approving, wt, nil)
			for _, r := range res.HeldRemovals {
				row := func(out string) string {
					for _, l := range strings.Split(out, "\n") {
						if strings.Contains(l, " "+r.Device+" ") {
							return strings.Join(strings.Fields(l), " ")
						}
					}
					return ""
				}
				if row(dry.String()) == "" || row(dry.String()) != row(approving.String()) {
					t.Errorf("%s\n dry run: %q\n approving: %q", r.Device, row(dry.String()), row(approving.String()))
				}
			}
		})
	}
}

func addressHeld(n int) []inventory.HeldChange {
	var out []inventory.HeldChange
	for i := 1; i <= n; i++ {
		out = append(out, inventory.HeldChange{Device: fmt.Sprintf("leaf-%02d", i), From: "key k", To: "key k",
			FromAddress: fmt.Sprintf("10.50.0.%d", i), ToAddress: fmt.Sprintf("10.0.255.%d, 10.50.0.%d", i, i)})
	}
	return out
}

// Devices that keep an address and get one in front of it are not told that their logins fail: the one sentence about changing devices
// holds for both kinds, and is said once.
func TestADeviceThatKeepsItsAddressIsNotToldThatItsLoginsFail(t *testing.T) {
	const sentence = "A device that sends from an address it keeps goes on working. One that sends from an address it loses can't log in after you approve, until you change it."
	res := inventory.Result{Outcome: "unchanged", HeldID: "83a94fbb50416621", ChangeLimit: 3, Held: addressHeld(40)}
	var b bytes.Buffer
	PrintResultAs(&b, res, false, "port49 inventory sync", termstyle.Style{})
	if strings.Count(b.String(), sentence) != 1 || strings.Contains(b.String(), "logins on them fail") {
		t.Errorf("before the approval:\n%s", b.String())
	}
	done := inventory.Result{Outcome: "published", Sequence: 9, Approval: inventory.ApprovalDone, Approving: "83a94fbb50416621", Allowed: addressHeld(40)}
	b.Reset()
	PrintResultAs(&b, done, false, "port49 inventory sync", termstyle.Style{})
	if strings.Count(b.String(), sentence) != 1 || strings.Contains(b.String(), "until it matches") || strings.Count(b.String(), "leaf-0") > 10 ||
		!strings.Contains(b.String(), "  changed  leaf-01, leaf-02") || len(strings.Fields(b.String())) > 150 {
		t.Errorf("after the approval, %d words:\n%s", len(strings.Fields(b.String())), b.String())
	}
}
