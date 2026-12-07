//go:build lab

package lab

import (
	"strings"
	"testing"
	"time"
)

func l40Base() l40Run {
	login := time.Unix(1_800_000_000, 0).UTC()
	return l40Run{
		Login:    login,
		Revoke:   login.Add(15*time.Minute + 2*time.Second),
		Interval: 15 * time.Minute,
		Reauths: []l40Reauth{
			{At: login.Add(15 * time.Minute), Answer: "permit context_matched"},
		},
		WireReqs:       1,
		ProbeFirstLine: "Hostname: srx1",
	}
}

func l40Repeating(withThird bool) l40Run {
	r := l40Base()
	r.Reauths = append(r.Reauths, l40Reauth{At: r.Login.Add(30 * time.Minute), Answer: "deny credential_revoked"})
	if withThird {
		r.Reauths = append(r.Reauths, l40Reauth{At: r.Login.Add(45 * time.Minute), Answer: "deny credential_revoked"})
	}
	r.WireReqs = len(r.Reauths)
	r.ProbeFirstLine = "^ unknown command"
	r.R3Wait = l40R3Waited
	return r
}

func TestL40ReauthsReadsTheUsersSessionRecords(t *testing.T) {
	recs := []map[string]any{
		{"event": "authorize_session", "ts": "2026-12-06T10:00:00.5Z", "verdict": "permit", "reason": "context_matched",
			"session": map[string]any{"username": sliceUser}},
		{"event": "authorize_command", "ts": "2026-12-06T10:01:00Z", "verdict": "permit", "reason": "x",
			"session": map[string]any{"username": sliceUser}},
		{"event": "authorize_session", "ts": "2026-12-06T10:02:00Z", "verdict": "permit", "reason": "context_matched",
			"session": map[string]any{"username": "someone_else"}},
		{"event": "authorize_session", "ts": "2026-12-06T10:15:00Z", "verdict": "deny", "reason": "credential_revoked",
			"session": map[string]any{"username": sliceUser}},
		{"event": "authorize_session", "ts": "not a time", "verdict": "permit", "reason": "context_matched",
			"session": map[string]any{"username": sliceUser}},
		{"event": "authorize_session", "ts": "2026-12-06T10:16:00Z", "verdict": "permit", "reason": "context_matched"},
	}
	got := l40Reauths(recs, sliceUser)
	if len(got) != 3 {
		t.Fatalf("got %d records: %+v", len(got), got)
	}
	if want := time.Date(2026, 12, 6, 10, 0, 0, 500_000_000, time.UTC); !got[0].At.Equal(want) || got[0].Answer != "permit context_matched" {
		t.Fatalf("first: %+v", got[0])
	}
	if got[1].Answer != "deny credential_revoked" || !got[2].At.IsZero() {
		t.Fatalf("rest: %+v", got[1:])
	}
}

func TestGradeL40Repeats(t *testing.T) {
	g := gradeL40(l40Repeating(true))
	if g.Answer != "repeats" || g.Invalid != "" || len(g.Failed) != 0 {
		t.Fatalf("%+v", g)
	}
	if len(g.Gaps) != 3 || g.Gaps[0] != 15*time.Minute || g.Gaps[1] != 15*time.Minute || g.Gaps[2] != 15*time.Minute {
		t.Fatalf("gaps %v", g.Gaps)
	}
	if len(g.Rows) == 0 {
		t.Fatal("no rows")
	}
}

func TestGradeL40RepeatsWithoutAThird(t *testing.T) {
	g := gradeL40(l40Repeating(false))
	if g.Answer != "repeats" || g.Invalid != "" || len(g.Failed) != 0 || len(g.Gaps) != 2 {
		t.Fatalf("%+v", g)
	}
	found := false
	for _, row := range g.Rows {
		if strings.HasPrefix(row[0], "R3") && strings.Contains(row[1], "none within 20m of R2") {
			found = true
		}
	}
	if !found {
		t.Fatalf("rows: %v", g.Rows)
	}
}

func TestGradeL40Once(t *testing.T) {
	g := gradeL40(l40Base())
	if g.Answer != "once" || g.Invalid != "" || len(g.Failed) != 0 || len(g.Gaps) != 1 {
		t.Fatalf("%+v", g)
	}
}

func TestGradeL40SecondNotRevokedFails(t *testing.T) {
	r := l40Repeating(true)
	r.Reauths[1].Answer = "permit context_matched"
	g := gradeL40(r)
	if g.Answer != "repeats" || len(g.Failed) != 1 || g.Invalid != "" {
		t.Fatalf("%+v", g)
	}
}

func TestGradeL40Invalid(t *testing.T) {
	cases := []struct {
		name   string
		mod    func(r *l40Run)
		cause  string
		failed bool
	}{
		{"no R1", func(r *l40Run) { r.Reauths, r.WireReqs = nil, 0 }, "no R1 within", false},
		{"R1 not permit", func(r *l40Run) { r.Reauths[0].Answer = "deny credential_revoked" }, "R1 was not permit", true},
		{"revocation failed", func(r *l40Run) { r.Revoke = time.Time{} }, "revocation was not made", false},
		{"revocation before R1", func(r *l40Run) { r.Revoke = r.Login.Add(time.Minute) }, "revocation came before R1", false},
		{"ended before R2", func(r *l40Run) { r.Ended = r.Login.Add(20 * time.Minute) }, "session ended before R2", false},
		{"transport died before R2", func(r *l40Run) { r.Dead = r.Login.Add(20 * time.Minute) }, "transport died before R2", false},
		{"records and wire differ", func(r *l40Run) { r.WireReqs = 2 }, "records do not match the wire", false},
		{"zero timestamp", func(r *l40Run) { r.Reauths[0].At = time.Time{} }, "unparsed timestamp", false},
		{"final probe ended", func(r *l40Run) { r.ProbeEnded = true }, "final probe", false},
		{"final probe not a prompt", func(r *l40Run) { r.ProbeFirstLine = "^ unknown command" }, "final probe", false},
		{"R2 before the revocation", func(r *l40Run) {
			*r = l40Repeating(true)
			r.Revoke = r.Login.Add(31 * time.Minute)
		}, "R2 came before the revocation", false},
		{"nothing at all, session ended", func(r *l40Run) {
			r.Reauths, r.WireReqs, r.Ended = nil, 0, r.Login.Add(time.Minute)
		}, "session ended before R1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := l40Base()
			c.mod(&r)
			g := gradeL40(r)
			if g.Answer != "" || !strings.Contains(g.Invalid, c.cause) {
				t.Fatalf("answer %q, invalid %q, want cause %q", g.Answer, g.Invalid, c.cause)
			}
			if c.failed && len(g.Failed) == 0 {
				t.Fatal("a Failed line was due")
			}
		})
	}
}

func TestGradeL40FailedSurvivesInvalid(t *testing.T) {
	r := l40Repeating(true)
	r.Reauths[1].Answer = "permit context_matched"
	r.WireReqs = 9
	g := gradeL40(r)
	if g.Invalid == "" || len(g.Failed) != 1 {
		t.Fatalf("a denied-outcome failure must not be hidden by INVALID: %+v", g)
	}
}

func TestGradeL40RowsPassTheLeakGate(t *testing.T) {
	for _, r := range []l40Run{l40Base(), l40Repeating(true), l40Repeating(false)} {
		var b strings.Builder
		for _, row := range gradeL40(r).Rows {
			b.WriteString(row[0] + " " + row[1] + "\n")
		}
		if hits := l73SummaryLeaks(b.String()); len(hits) > 0 {
			t.Fatalf("%v in %s", hits, b.String())
		}
		if strings.Contains(b.String(), "—") {
			t.Fatal("em dash in prose")
		}
	}
}

func TestGradeL40R3RowSaysWhyThereIsNone(t *testing.T) {
	cases := []struct{ wait, want string }{
		{l40R3Waited, "none within 20m of R2"},
		{l40R3Ended, "session ended"},
		{l40R3Died, "transport died"},
		{l40R3Skipped, "no wait ran"},
		{"", "R2 came after its wait"},
	}
	for _, c := range cases {
		r := l40Repeating(false)
		r.R3Wait = c.wait
		if c.wait == l40R3Skipped {
			r.ProbeEnded = true
		}
		g := gradeL40(r)
		var got string
		for _, row := range g.Rows {
			if strings.HasPrefix(row[0], "R3") {
				got = row[1]
			}
		}
		if !strings.Contains(got, c.want) {
			t.Fatalf("%s: R3 row %q, want %q", c.wait, got, c.want)
		}
		if g.Answer != "repeats" || g.Invalid != "" {
			t.Fatalf("%s: %+v", c.wait, g)
		}
	}
}

func TestGradeL40SecondDeniedForAnotherReasonFails(t *testing.T) {
	r := l40Repeating(true)
	r.Reauths[1].Answer = "deny policy_no_match"
	g := gradeL40(r)
	if g.Answer != "repeats" || len(g.Failed) != 1 || !strings.Contains(g.Failed[0], "deny policy_no_match") {
		t.Fatalf("%+v", g)
	}
}

func TestGradeL40MissingR1RecordWithWireRequestIsAMismatch(t *testing.T) {
	r := l40Base()
	r.Reauths, r.WireReqs = nil, 1
	g := gradeL40(r)
	if g.Answer != "" || !strings.Contains(g.Invalid, "R1 has no record") || !strings.Contains(g.Invalid, "do not match the wire") ||
		strings.Contains(g.Invalid, "no R1 within") {
		t.Fatalf("%q", g.Invalid)
	}
}

func TestGradeL40GapsAreByIndex(t *testing.T) {
	r := l40Repeating(true)
	r.Reauths[0].At = time.Time{}
	g := gradeL40(r)
	if len(g.Gaps) != 3 || g.Gaps[0] != 0 || g.Gaps[1] != 0 || g.Gaps[2] != 15*time.Minute {
		t.Fatalf("gaps %v", g.Gaps)
	}
	for _, row := range g.Rows {
		if row[0] == "R1" {
			t.Fatalf("R1 row must not show another reauth's gap: %v", row)
		}
	}
}
