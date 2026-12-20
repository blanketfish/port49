package lab

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The decision log is overwritten by every deploy, so a cell's records are copied out at its end. Mint records are left out
// (they carry what a person minted), and every other record is kept as the log wrote it.
func TestL98KeepRecordsDropsMint(t *testing.T) {
	recs := []map[string]any{
		{"event": "mint", "ts": "2026-12-18T10:00:00Z", "principal": "user:x"},
		{"event": "authorize_session", "ts": "2026-12-18T10:00:01Z", "verdict": "deny", "reason": "store_unavailable"},
		{"event": "redeem", "ts": "2026-12-18T10:00:02Z"},
	}
	got := string(l98KeepRecords(recs))
	if strings.Contains(got, "mint") || strings.Contains(got, "user:x") {
		t.Errorf("a mint record was kept: %q", got)
	}
	if lines := strings.Split(strings.TrimSpace(got), "\n"); len(lines) != 2 || !strings.Contains(lines[0], "store_unavailable") {
		t.Errorf("%q", got)
	}
	if got := l98KeepRecords(nil); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

// The window around the console login: 5 s before it to 60 s after. A record with no readable time is kept, never dropped
// silently.
func TestL98RecordsInWindow(t *testing.T) {
	at := time.Date(2026, 12, 18, 10, 0, 30, 0, time.UTC)
	mk := func(ts string) map[string]any { return map[string]any{"event": "redeem", "ts": ts} }
	recs := []map[string]any{
		mk("2026-12-18T10:00:24Z"), // 6 s before: out
		mk("2026-12-18T10:00:25Z"), // 5 s before: in
		mk("2026-12-18T10:01:30Z"), // 60 s after: in
		mk("2026-12-18T10:01:31Z"), // 61 s after: out
		{"event": "redeem", "ts": "not a time"},
	}
	got := l98RecordsInWindow(recs, at, 5*time.Second, 60*time.Second)
	if len(got) != 3 || got[0]["ts"] != "2026-12-18T10:00:25Z" || got[1]["ts"] != "2026-12-18T10:01:30Z" || got[2]["ts"] != "not a time" {
		t.Errorf("%v", got)
	}
}

// The note's sentence about the window says what was kept and what was not, counts the kept records (no mint), and gives each
// record's offset from the step's start, so a late record of the SSH login before it is not read as the console's.
func TestL98WindowFact(t *testing.T) {
	start := time.Date(2026, 12, 18, 10, 0, 30, 0, time.UTC)
	recs := []map[string]any{
		{"event": "mint", "ts": "2026-12-18T10:00:29Z"},
		{"event": "authorize_session", "verdict": "deny", "reason": "store_unavailable", "ts": "2026-12-18T10:00:28.5Z"},
		{"event": "redeem", "verdict": "permit", "reason": "ok", "ts": "2026-12-18T10:00:41Z"},
	}
	if n := l98CountKept(recs); n != 2 {
		t.Errorf("kept %d", n)
	}
	got := l98WindowFact("dstop-console-error", start, recs, []string{"records", "console"}, []string{"port49d log"})
	for _, want := range []string{"console step started at 10:00:30", "from 5 s before", "2 records", "-1.5s authorize_session deny store_unavailable", "+11.0s redeem permit ok", "kept: records, console", "not kept: port49d log"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	if strings.Contains(got, "typed") || strings.Contains(got, "mint") {
		t.Errorf("%q", got)
	}
	if got := l98WindowFact("x", start, nil, []string{"records"}, nil); strings.Contains(got, "not kept") || !strings.Contains(got, "0 records") {
		t.Errorf("%q", got)
	}
}

// What the harness does with a console step under ERROR, read from its source: the time typed, the window, the console's
// words and port49d's own log are kept, and the cell's records are copied at the end of every cell.
func TestL98HarnessKeepsTheWindowAndTheCellRecords(t *testing.T) {
	raw, err := os.ReadFile("l98_test.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	body := func(name string) string {
		i := strings.Index(src, "func (v *l98Env) "+name+"(")
		if i < 0 {
			t.Fatalf("no %s", name)
		}
		j := strings.Index(src[i+1:], "\nfunc ")
		if j < 0 {
			return src[i:]
		}
		return src[i : i+1+j]
	}
	if b := body("add"); !strings.Contains(b, "v.keepCellRecords(") {
		t.Error("add no longer copies the cell's records out of the decision log")
	}
	b := body("cellDstop")
	for _, want := range []string{"v.keepConsoleWindow(", "errOff", "again after the wait"} {
		if !strings.Contains(b, want) {
			t.Errorf("cellDstop lacks %q", want)
		}
	}
	k := body("keepConsoleWindow")
	for _, want := range []string{"l98ConsoleWindowAfter", "l98RecordsInWindow(", "errPath", "-console.txt"} {
		if !strings.Contains(k, want) {
			t.Errorf("the window keeper lacks %q", want)
		}
	}
}
