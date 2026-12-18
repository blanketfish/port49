package lab

import (
	"encoding/json"
	"time"
)

// The decision log is overwritten by every deploy, so what a cell showed has to be copied out of it before the next one.

// l98ConsoleWindowAfter is how long after a console login typed under ERROR the harness keeps port49's records and port49d's
// own log, and l98ConsoleWindowBefore how long before it.
const (
	l98ConsoleWindowBefore = 5 * time.Second
	l98ConsoleWindowAfter  = 60 * time.Second
)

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
