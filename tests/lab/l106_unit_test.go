package lab

import (
	"strings"
	"testing"
	"time"
)

func TestL106NotReached(t *testing.T) {
	if !l106NotReached("1 session not reached: close it on the device") {
		t.Error("an answer that says not reached was not recognized")
	}
	if l106NotReached("nothing stands against user:alice; every session was refused") {
		t.Error("an answer with no not-reached line was taken for one")
	}
}

func TestL106Candidates(t *testing.T) {
	j := l106Candidates("juniper_vjunos-router", "slice01", "p3")
	if len(j) != 2 || j[0] != "request system logout user slice01" || j[1] != "request system logout terminal p3" {
		t.Fatalf("junos candidates: %v", j)
	}
	if got := l106Candidates("juniper_vsrx", "x", ""); len(got) != 1 {
		t.Errorf("without a terminal there is only the by-name command: %v", got)
	}
	if got := l106Candidates("nokia_srlinux", "x", "1"); len(got) != 0 {
		t.Errorf("SR Linux closes by session id, not by candidate: %v", got)
	}
}

func TestL106Steps(t *testing.T) {
	if got := l106StepCmd(l106Steps[0], "19"); got != "tools system aaa authentication session 19 stop" {
		t.Errorf("step 1: %q", got)
	}
	if got := l106StepCmd(l106Steps[1], "18"); got != "tools system aaa authentication session 18 disconnect" {
		t.Errorf("step 2: %q", got)
	}
	out := "| ID | User | Service | Method | Priv | TTY | Login | Role |\n" +
		"| 17 | slice01 | sshd | tacacs | 15 | ssh | 2026 | p49-admin |\n" +
		"| 18 | slice01 | srlinux-cli | tacacs | 15 | pts/1 | 2026 | p49-admin |\n" +
		"| 19 | slice01 | sshd | tacacs | 15 | ssh | 2026 | p49-admin |\n" +
		"| 20 | slice01 | srlinux-cli | tacacs | 15 | pts/2 | 2026 | p49-admin |\n"
	if got := l106Rows(out, "slice01", "srlinux-cli"); len(got) != 2 || got[0] != "18" || got[1] != "20" {
		t.Errorf("cli rows: %v", got)
	}
	if got := l106Rows(out, "slice01", "sshd"); len(got) != 2 || got[1] != "19" {
		t.Errorf("sshd rows: %v", got)
	}
}

func closedIn(d time.Duration) l106Closed {
	return l106Closed{Ended: true, TransportDown: true, After: d}
}

func goodRun() l106Run {
	return l106Run{
		Platform: "juniper_vjunos-router", RevokeText: "1 session not reached", ARunsAfterRevoke: true,
		Cmd: "request system logout user slice01", A: closedIn(2 * time.Second), BSurvives: true,
		AReloginRefused: true,
		DA1:             closedIn(time.Second), DA2: closedIn(time.Second), DC: l106Closed{}, DCRuns: true,
		E: closedIn(time.Second), EUsed: "breakglass", ECmd: "request system logout user slice01", CStaysB: true,
		F: l106NewChan{Tried: true, OthersKept: true, SimilarKept: true, ListChecked: true}, MatchForm: l106DocumentedMatch,
	}
}

func TestL106GradePass(t *testing.T) {
	if f := l106Grade(goodRun()); len(f) != 0 {
		t.Fatalf("a good run failed: %v", f)
	}
}

func TestL106GradeFails(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*l106Run)
		want string
	}{
		{"revoke reached it", func(r *l106Run) { r.RevokeText = "all sessions refused" }, "not reached"},
		{"session did not run after revoke", func(r *l106Run) { r.ARunsAfterRevoke = false }, "still run"},
		{"no command closed it", func(r *l106Run) { r.Cmd = "" }, "no command"},
		{"channel stayed", func(r *l106Run) { r.A = l106Closed{} }, "did not end"},
		{"B killed", func(r *l106Run) { r.BSurvives = false }, "admin's own"},
		{"A back in", func(r *l106Run) { r.AReloginRefused = false }, "refused"},
		{"C closed", func(r *l106Run) { r.DC = closedIn(time.Second) }, "unrelated"},
		{"C dead without ending", func(r *l106Run) { r.DCRuns = false }, "unrelated"},
		{"no A session closed in d", func(r *l106Run) { r.DA1, r.DA2 = l106Closed{}, l106Closed{} }, "neither"},
		{"break-glass failed", func(r *l106Run) { r.E = l106Closed{} }, "break-glass"},
	}
	for _, c := range cases {
		r := goodRun()
		c.mut(&r)
		f := strings.Join(l106Grade(r), "; ")
		if !strings.Contains(f, c.want) {
			t.Errorf("%s: failures %q lack %q", c.name, f, c.want)
		}
	}
}

func TestL106AnswerNamesCommandAndCount(t *testing.T) {
	r := goodRun()
	r.DCmd = r.Cmd
	a := l106Answer(r)
	if !strings.Contains(a, "request system logout user slice01") || !strings.Contains(a, "both") {
		t.Errorf("answer: %q", a)
	}
	r.DA2 = l106Closed{}
	if a := l106Answer(r); !strings.Contains(a, "one of") {
		t.Errorf("a command that closes one of two says so: %q", a)
	}
	r.DCmd, r.DRest = "request system logout terminal pts/2", "request system logout user slice01 all"
	a = l106Answer(r)
	if !strings.Contains(a, "did not work as typed") || !strings.Contains(a, "terminal pts/2") || !strings.Contains(a, "user slice01 all` the other") {
		t.Errorf("a command that needs a second form says so: %q", a)
	}
}

func TestL106SessionID(t *testing.T) {
	out := "| ID | User | Service | Method | Priv | TTY | Login | Role |\n" +
		"| 7  | slice01  | ssh | tacacs | 15 | pts/1 | 2026-12-26 | p49-admin |\n" +
		"| 9  | slice02* | ssh | tacacs | 15 | pts/2 | 2026-12-26 | p49-admin |\n"
	if got := l106SessionIDs(out, "slice01"); len(got) != 1 || got[0] != "7" {
		t.Errorf("ids: %v", got)
	}
	if got := l106SessionIDs(out, "nobody"); len(got) != 0 {
		t.Errorf("ids for nobody: %v", got)
	}
}

func TestL106Clean(t *testing.T) {
	in := "ok line\nthe password is x\nA token here\nid abcdefghijklmnopqrstuvwxyz0123 end"
	got := l106Clean(in)
	if strings.Contains(got, "password") || strings.Contains(got, "token") || strings.Contains(got, "abcdefghijklmnop") ||
		!strings.Contains(got, "ok line") || !strings.Contains(got, "<LONG>") {
		t.Errorf("clean: %q", got)
	}
}

func TestL106JunosTTYs(t *testing.T) {
	out := "USER     TTY      FROM       LOGIN@  IDLE WHAT\nslice01  p0       10.0.0.1   9:00PM  -    cli\nslice02  p1       10.0.0.1   9:00PM  -    cli\nslice01  p2       10.0.0.1   9:01PM  -    cli\n"
	if got := l106JunosTTYs(out, "slice01"); len(got) != 2 || got[0] != "p0" || got[1] != "p2" {
		t.Errorf("ttys: %v", got)
	}
}

func TestL106AnswerSameCommandOnAnotherSession(t *testing.T) {
	r := goodRun()
	r.Platform = "nokia_srlinux"
	r.Cmd = "tools system aaa authentication session 19 disconnect"
	r.DCmd = "tools system aaa authentication session 21 disconnect"
	r.DA2 = l106Closed{}
	if a := l106Answer(r); strings.Contains(a, "did not work") || !strings.Contains(a, "one of A's two") {
		t.Errorf("the same command on another id was taken for a different one: %q", a)
	}
}

func TestL106NewChannelGrade(t *testing.T) {
	ok := goodRun()
	ok.F = l106NewChan{Tried: true, OthersKept: true, SimilarKept: true, ListChecked: true}
	if f := l106Grade(ok); len(f) != 0 {
		t.Fatalf("refused new channels failed: %v", f)
	}
	notTried := goodRun()
	notTried.F = l106NewChan{}
	if f := strings.Join(l106Grade(notTried), ";"); !strings.Contains(f, "(f) not measured") {
		t.Errorf("an unmeasured (f) passed: %q", f)
	}
	ran := goodRun()
	ran.F = l106NewChan{Tried: true, PtyOpened: true, PtyRan: true}
	if f := strings.Join(l106Grade(ran), ";"); !strings.Contains(f, "(f)") || !strings.Contains(f, "no command was found") {
		t.Errorf("a new channel that ran with no fix passed: %q", f)
	}
	fixed := ran
	fixed.FFix = "request system logout pid 1"
	fixed.FFixed = l106NewChan{Tried: true, OthersKept: true, SimilarKept: true, ListChecked: true}
	fixed.EFix = fixed.FFix
	if f := l106Grade(fixed); len(f) != 0 {
		t.Errorf("a fix that stops new channels failed: %v", f)
	}
	still := fixed
	still.FFixed = l106NewChan{Tried: true, ExecOpened: true, OthersKept: true, SimilarKept: true, ListChecked: true}
	if f := strings.Join(l106Grade(still), ";"); !strings.Contains(f, "still") {
		t.Errorf("a fix that leaves a channel open passed: %q", f)
	}
	mux := goodRun()
	mux.F = l106NewChan{Tried: true, MuxOpened: true, MuxRan: true}
	if !mux.F.Ran() {
		t.Error("a ControlMaster channel that ran is not a run")
	}
}

func TestL106AnswerSaysWhatEndsTheConnection(t *testing.T) {
	r := goodRun()
	r.DCmd = r.Cmd
	r.F = l106NewChan{Tried: true, PtyOpened: true, PtyRan: true}
	r.FFix = "start shell command \"kill 99\""
	r.FFixed = l106NewChan{Tried: true}
	if a := l106Answer(r); !strings.Contains(a, "kill 99") || !strings.Contains(a, "new channel") {
		t.Errorf("answer: %q", a)
	}
	r.F, r.FFix = l106NewChan{Tried: true}, ""
	if a := l106Answer(r); !strings.Contains(a, "refused a new channel") {
		t.Errorf("answer: %q", a)
	}
}

func TestL106ChannelSummary(t *testing.T) {
	n := l106NewChan{Tried: true, PtyOpened: true, PtyRan: true, ExecOpened: true, MuxOpened: false}
	s := n.Summary()
	for _, want := range []string{"pty shell opened and ran", "exec opened but did not run", "ControlMaster channel refused"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary %q lacks %q", s, want)
		}
	}
}

func TestL106RecordLines(t *testing.T) {
	recs := []map[string]any{
		{"event": "authorize_session", "verdict": "deny", "reason": "credential_revoked", "session": map[string]any{"username": "slice01"}},
		{"event": "account", "session": map[string]any{"username": "slice02"}},
		{"event": "authorize_command", "verdict": "permit", "reason": "x", "session": map[string]any{"username": "slice01"}},
	}
	got := l106RecordLines(recs, "slice01")
	if len(got) != 2 || got[0] != "authorize_session deny credential_revoked" {
		t.Errorf("lines: %v", got)
	}
}

func TestL106ProcessPids(t *testing.T) {
	out := "show system processes | match \"sshd: \" \n" +
		"14918 -  Ss     0:00.05 sshd: slice02 [priv] (sshd)\n" +
		"14920 -  S      0:00.03 sshd: remote@0 (sshd)\n" +
		"15638 -  Ss     0:00.04 sshd: slice01 [priv] (sshd)\n" +
		"15640 -  I      0:00.02 sshd: remote@notty (sshd)\n" +
		"15991 -  Ss     0:00.05 sshd: slice01 [priv] (sshd)\n" +
		"15993 -  I      0:00.01 sshd: remote@2 (sshd)\n" +
		"slice02@srx1> \n"
	if got := l106PrivPids(out, "slice01"); len(got) != 2 || got[0] != "15638" || got[1] != "15991" {
		t.Errorf("priv pids: %v", got)
	}
	if got := l106ChildPids(out, []string{"pts/2", "pts/3"}); len(got) != 1 || got[0] != "15993" {
		t.Errorf("child pids: %v", got)
	}
	if got := l106PrivPids(out, "nobody"); len(got) != 0 {
		t.Errorf("pids for nobody: %v", got)
	}
}

func TestL106GradeConnectionInCellE(t *testing.T) {
	r := goodRun()
	r.F = l106NewChan{Tried: true, PtyOpened: true, PtyRan: true}
	r.FFix, r.FFixed = "request system logout pid <pid>", l106NewChan{Tried: true, OthersKept: true, SimilarKept: true, ListChecked: true}
	r.EFix = r.FFix
	r.E = l106Closed{Ended: true, TransportDown: false}
	if f := strings.Join(l106Grade(r), ";"); !strings.Contains(f, "(e)") || !strings.Contains(f, "connection") {
		t.Errorf("break-glass leaving the connection passed: %q", f)
	}
	r.E.TransportDown = true
	if f := l106Grade(r); len(f) != 0 {
		t.Errorf("failed: %v", f)
	}
}

func TestL106GradeFixMustLeaveOthersAlone(t *testing.T) {
	r := goodRun()
	r.F = l106NewChan{Tried: true, PtyOpened: true, PtyRan: true}
	r.FFix = "request system process terminate <pid>"
	r.FFixed = l106NewChan{Tried: true, OthersKept: true, SimilarKept: true, ListChecked: true}
	r.EFix = r.FFix
	if f := l106Grade(r); len(f) != 0 {
		t.Fatalf("a fix that leaves others alone failed: %v", f)
	}
	r.FFixed.OthersKept = false
	if f := strings.Join(l106Grade(r), ";"); !strings.Contains(f, "unrelated") {
		t.Errorf("a fix that ended another user's session passed: %q", f)
	}
}

func TestL106StrictJudge(t *testing.T) {
	good := func() l106Run { return goodRun() }
	fixedRun := func() l106Run {
		r := good()
		r.F = l106NewChan{Tried: true, PtyOpened: true, PtyRan: true}
		r.FFix = "request system process terminate <pid>"
		r.FFixed = l106NewChan{Tried: true, OthersKept: true, SimilarKept: true, ListChecked: true}
		r.EFix = r.FFix
		return r
	}
	if f := l106Grade(fixedRun()); len(f) != 0 {
		t.Fatalf("the good fixed run failed: %v", f)
	}
	cases := []struct {
		name string
		mut  func(*l106Run)
		want string
	}{
		{"no-fix: connection up at 60 s", func(r *l106Run) { r.F.UpAfter60 = true }, "60"},
		{"no-fix: master up at 60 s", func(r *l106Run) { r.F.MuxUpAfter60 = true }, "60"},
		{"no-fix: channel opened but ran nothing", func(r *l106Run) { r.F.ExecOpened = true }, "opened"},
		{"no-fix: B or C ended", func(r *l106Run) { r.F.OthersKept = false }, "unrelated"},
		{"no-fix: the similar login ended", func(r *l106Run) { r.F.SimilarKept = false }, "starts with"},
		{"no-fix: listing not checked", func(r *l106Run) { r.F.ListChecked = false }, "listing"},
		{"no-fix: lines left", func(r *l106Run) { r.F.LeftAfter = 1 }, "listing"},
		{"fix: connection up at 60 s", func(r *l106Run) { *r = fixedRun(); r.FFixed.UpAfter60 = true }, "60"},
		{"fix: round not run", func(r *l106Run) { *r = fixedRun(); r.FFixed.Tried = false }, "fix round"},
		{"fix: similar login ended", func(r *l106Run) { *r = fixedRun(); r.FFixed.SimilarKept = false }, "starts with"},
		{"fix: break-glass used another command", func(r *l106Run) { *r = fixedRun(); r.EFix = "something else" }, "another command"},
		{"no-fix: break-glass used another command", func(r *l106Run) { r.ECmd = "request system logout all" }, "another command"},
		{"e: connection up", func(r *l106Run) { r.E.TransportDown = false }, "connection"},
		{"b: C ended", func(r *l106Run) { r.CStaysB = false }, "(b)"},
	}
	for _, c := range cases {
		r := good()
		c.mut(&r)
		if f := strings.Join(l106Grade(r), "; "); !strings.Contains(f, c.want) {
			t.Errorf("%s: failures %q lack %q", c.name, f, c.want)
		}
	}
}

func TestL106ExactNames(t *testing.T) {
	procs := "100 -  Is  0:00.02 sshd: slice01 [priv] (sshd)\n" +
		"101 -  Is  0:00.02 sshd: slice012 [priv] (sshd)\n" +
		"102 -  Is  0:00.02 sshd: slice01.smith [priv] (sshd)\n" +
		"103 -  S   0:00.01 sshd: remote@2 (sshd)\n" + "104 -  S   0:00.01 sshd: remote@12 (sshd)\n"
	if got := l106PrivPids(procs, "slice01"); len(got) != 1 || got[0] != "100" {
		t.Errorf("a name that starts with slice01 was taken for it: %v", got)
	}
	if got := l106ChildPids(procs, []string{"pts/2"}); len(got) != 1 || got[0] != "103" {
		t.Errorf("pts/2 matched another terminal: %v", got)
	}
	users := "USER     TTY      FROM\nslice01  pts/2  x\nslice012 pts/3  x\n"
	if got := l106JunosTTYs(users, "slice01"); len(got) != 1 || got[0] != "pts/2" {
		t.Errorf("tty of a similar name: %v", got)
	}
	tbl := "| ID | User | Service | Method | Priv | TTY | Login | Role |\n" +
		"| 7  | slice01  | sshd | tacacs | 15 | ssh | 2026 | r |\n" +
		"| 8  | slice012 | sshd | tacacs | 15 | ssh | 2026 | r |\n"
	if got := l106Rows(tbl, "slice01", "sshd"); len(got) != 1 || got[0] != "7" {
		t.Errorf("rows of a similar name: %v", got)
	}
	if got := l106SessionIDs(tbl, "slice01"); len(got) != 1 {
		t.Errorf("ids of a similar name: %v", got)
	}
}

func TestL106ChannelKinds(t *testing.T) {
	for _, n := range []l106NewChan{{ExecRan: true}, {PtyRan: true}, {MuxRan: true}} {
		if !n.Ran() {
			t.Errorf("%+v does not count as run", n)
		}
	}
	for _, n := range []l106NewChan{{ExecOpened: true}, {PtyOpened: true}, {MuxOpened: true}} {
		if !n.Open() {
			t.Errorf("%+v does not count as open", n)
		}
	}
	if (l106NewChan{}).Open() || (l106NewChan{}).Ran() {
		t.Error("an empty round opened something")
	}
}

func TestL106MatchOnlyTheExactLogin(t *testing.T) {
	both := "100 -  Is  0:00.02 sshd: slice01 [priv] (sshd)\n101 -  Is  0:00.02 sshd: slice012 [priv] (sshd)\n"
	only := "100 -  Is  0:00.02 sshd: slice01 [priv] (sshd)\n"
	if l106ListsOnly(both, "slice01", "slice012") {
		t.Error("a listing with the similar login passed")
	}
	if !l106ListsOnly(only, "slice01", "slice012") {
		t.Error("a listing of only the exact login failed")
	}
	if l106ListsOnly("", "slice01", "slice012") {
		t.Error("an empty listing passed")
	}
}

func TestL106JunosNeedsTheDocumentedMatchForm(t *testing.T) {
	r := goodRun()
	r.MatchForm = ""
	if f := strings.Join(l106Grade(r), ";"); !strings.Contains(f, "match") {
		t.Errorf("a Junos run with no exact match form passed: %q", f)
	}
	r.MatchForm = `show system processes | match "sshd: "`
	if f := strings.Join(l106Grade(r), ";"); !strings.Contains(f, "match") {
		t.Errorf("a Junos run that fell back to the broad listing passed: %q", f)
	}
	r = goodRun()
	r.Platform = "nokia_srlinux"
	r.MatchForm = ""
	if f := l106Grade(r); len(f) != 0 {
		t.Errorf("SR Linux has no match form to grade: %v", f)
	}
}
