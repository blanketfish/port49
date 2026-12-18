package lab

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// The decision log is overwritten by every deploy, so what a cell showed has to be copied out of it before the next one.

// l98ConsoleWindowAfter is how long after a console login typed under ERROR the harness keeps port49's records and port49d's
// own log, and l98ConsoleWindowBefore how long before it.
const l98ConsoleWindowBefore = 5 * time.Second

// l98ConsoleWindowAfter is a variable only so the fake router's test can shorten it; a real run never changes it.
var l98ConsoleWindowAfter = 60 * time.Second

// l98KeepRecords is the records as JSON lines, as the log wrote them, with the mint records left out: they carry what a
// person minted, and no question about a login needs them.
func l98KeepRecords(recs []map[string]any) []byte {
	var out []byte
	for _, r := range recs {
		if ev, _ := r["event"].(string); ev == "mint" {
			continue
		}
		b, err := json.Marshal(r)
		if err != nil {
			continue
		}
		out = append(out, b...)
		out = append(out, '\n')
	}
	return out
}

// l98CountKept is how many of the records l98KeepRecords keeps.
func l98CountKept(recs []map[string]any) int {
	n := 0
	for _, r := range recs {
		if ev, _ := r["event"].(string); ev != "mint" {
			n++
		}
	}
	return n
}

// l98WindowFact is the note's sentence about a console step's window: when the step started (the login is typed seconds
// later, after the console is reset), each kept record's offset from that start, and what was kept and what was not.
func l98WindowFact(name string, start time.Time, recs []map[string]any, kept, notKept []string) string {
	var offs []string
	for _, r := range recs {
		if ev, _ := r["event"].(string); ev == "mint" {
			continue
		}
		words := []string{}
		for _, k := range []string{"event", "verdict", "reason"} {
			if s, _ := r[k].(string); s != "" {
				words = append(words, s)
			}
		}
		at := "?"
		if ts, err := time.Parse(time.RFC3339Nano, fmt.Sprint(r["ts"])); err == nil {
			at = fmt.Sprintf("%+.1fs", ts.Sub(start).Seconds())
		}
		offs = append(offs, at+" "+strings.Join(words, " "))
	}
	s := fmt.Sprintf("Dstop, %s: console step started at %s UTC (the login follows seconds later); port49 records from 5 s before it to 60 s after it, %d records (offset from the start): %s; kept: %s",
		name, start.UTC().Format("15:04:05"), len(offs), strings.Join(offs, "; "), strings.Join(kept, ", "))
	if len(notKept) > 0 {
		s += "; not kept: " + strings.Join(notKept, ", ")
	}
	return s + "."
}

// l98RecordsInWindow is the records whose time lies from before ahead of at to after after it. A record whose time cannot
// be read is kept: a record is never dropped for a reason nobody can check.
func l98RecordsInWindow(recs []map[string]any, at time.Time, before, after time.Duration) []map[string]any {
	var out []map[string]any
	for _, r := range recs {
		s, _ := r["ts"].(string)
		ts, err := time.Parse(time.RFC3339Nano, s)
		if err != nil || (!ts.Before(at.Add(-before)) && !ts.After(at.Add(after))) {
			out = append(out, r)
		}
	}
	return out
}
