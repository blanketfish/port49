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
	j := l106Candidates("juniper_vjunos-router", "slice01", "4321")
	if len(j) != 2 || j[0] != "request system logout user slice01" || j[1] != "request system logout terminal 4321" {
		t.Fatalf("junos candidates: %v", j)
	}
	s := l106Candidates("nokia_srlinux", "slice01", "17")
	for _, c := range s {
		if strings.Contains(c, "<id>") || strings.Contains(c, "slice01<") {
			t.Errorf("a placeholder is left in %q", c)
		}
	}
	if len(s) == 0 || !strings.Contains(s[0], "17") {
		t.Errorf("srlinux candidates carry no session id: %v", s)
	}
	if got := l106Candidates("cisco_nxos", "x", ""); len(got) != 0 {
		t.Errorf("a platform this entry does not measure has candidates: %v", got)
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
		E: closedIn(time.Second), EUsed: "breakglass",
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
		{"tcp stayed", func(r *l106Run) { r.A.TransportDown = false }, "connection"},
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
	a := l106Answer(r)
	if !strings.Contains(a, "request system logout user slice01") || !strings.Contains(a, "both") {
		t.Errorf("answer: %q", a)
	}
	r.DA2 = l106Closed{}
	if a := l106Answer(r); !strings.Contains(a, "one of") {
		t.Errorf("a command that closes one of two says so: %q", a)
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

func TestL106Fill(t *testing.T) {
	if got := l106Fill("tools system aaa authentication session 17 close", "42"); got != "tools system aaa authentication session 42 close" {
		t.Errorf("fill: %q", got)
	}
}
