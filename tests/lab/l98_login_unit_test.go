package lab

import (
	"strings"
	"testing"
	"time"
)

// Each step that can fail gives a sentence of its own, so a note tells the six causes apart.
func TestL98LoginTryFactsDifferPerStage(t *testing.T) {
	seen := map[string]string{}
	for _, st := range []string{l98StageTCP, l98StageBanner, l98StageHandshake, l98StageLogin, l98StageSession, l98StagePrompt} {
		f := l98LoginTryFact("A2", l98LoginTry{N: 2, At: 12 * time.Second, Took: 15 * time.Second, Stage: st, Err: "i/o timeout"}, "")
		if prev, ok := seen[f]; ok {
			t.Errorf("%s and %s say the same: %q", st, prev, f)
		}
		seen[f] = st
		for _, want := range []string{"A2, login try 2, 12s after the first, took 15s: ", "(the SSH client said: i/o timeout)"} {
			if !strings.Contains(f, want) {
				t.Errorf("%s: no %q in %q", st, want, f)
			}
		}
	}
	if f := l98LoginTryFact("A2", l98LoginTry{N: 3, At: 20 * time.Second, Took: time.Second}, "At this try x."); !strings.Contains(f, "the login worked.") || !strings.HasSuffix(f, "At this try x.") || strings.Contains(f, "SSH client said") {
		t.Errorf("%q", f)
	}
}

func TestL98ParseLoadavg(t *testing.T) {
	if a, b, ok := l98ParseLoadavg("4.23 4.25 3.47 2/1234 56789\n"); !ok || a != "4.23" || b != "4.25" {
		t.Errorf("%q %q %v", a, b, ok)
	}
	if _, _, ok := l98ParseLoadavg("nonsense"); ok {
		t.Error("nonsense read")
	}
}

// A program name with spaces and parentheses is read whole; the CPU time is utime and stime, in ticks.
func TestL98ParseProcStat(t *testing.T) {
	raw := "4242 (qemu-system-x86) S 4200 4242 4242 0 -1 4194560 100 0 0 0 150 50 0 0 20 0 8 0 100 1000 200 18446744073709551615"
	pid, p, ok := l98ParseProcStat(raw)
	if !ok || pid != 4242 || p.Comm != "qemu-system-x86" || p.Ppid != 4200 || p.Ticks != 200 {
		t.Errorf("%d %+v %v", pid, p, ok)
	}
	pid, p, ok = l98ParseProcStat("77 (a (b) c) R 1 77 77 0 -1 0 0 0 0 0 5 6 0 0 20 0 1 0 1 1 1 1")
	if !ok || pid != 77 || p.Comm != "a (b) c" || p.Ticks != 11 {
		t.Errorf("%d %+v %v", pid, p, ok)
	}
	if _, _, ok := l98ParseProcStat("garbage"); ok {
		t.Error("garbage read")
	}
}

// The router's qemu is the one under the container's first process; the largest other process is named by program only.
func TestL98CPUWords(t *testing.T) {
	before := map[int]l98Proc{
		100: {"containerd-shim", 1, 0}, 101: {"qemu-system-x86", 100, 1000}, 200: {"qemu-system-x86", 1, 0},
		300: {"go", 1, 0}, 301: {"ugrep", 300, 0},
	}
	after := map[int]l98Proc{
		100: {"containerd-shim", 1, 1}, 101: {"qemu-system-x86", 100, 1196}, 200: {"qemu-system-x86", 1, 500},
		300: {"go", 1, 100}, 301: {"ugrep", 300, 30},
	}
	got := l98CPUWords(before, after, 2*time.Second, 100)
	if !strings.Contains(got, "the router's qemu-system-x86 used 98% of one CPU") || !strings.Contains(got, "the largest other process was qemu-system-x86 at 250%") {
		t.Errorf("%q", got)
	}
	if strings.Contains(got, "ugrep") && strings.Contains(got, "/") {
		t.Errorf("arguments or paths in %q", got)
	}
	if got := l98CPUWords(before, after, 2*time.Second, 999); !strings.Contains(got, "the router's qemu process was not found") {
		t.Errorf("%q", got)
	}
	if got := l98LoadWords("3.10", "4.20", got); !strings.Contains(got, "load was 3.10 (1 minute) and 4.20 (5 minutes)") {
		t.Errorf("%q", got)
	}
}

// A reused process id has fewer ticks than the one before: it is skipped, not subtracted as unsigned numbers.
func TestL98CPUWordsSkipsAProcessWhoseTicksWentDown(t *testing.T) {
	before := map[int]l98Proc{5: {"old", 1, 900000}, 6: {"qemu-system-x86", 1, 100}}
	after := map[int]l98Proc{5: {"new", 1, 10}, 6: {"qemu-system-x86", 1, 150}}
	got := l98CPUWords(before, after, time.Second, 0)
	if strings.Contains(got, "new") || strings.Contains(got, "%") && strings.Contains(got, "18446744") {
		t.Errorf("a reused id was counted: %q", got)
	}
	if !strings.Contains(got, "qemu-system-x86 used 50%") {
		t.Errorf("%q", got)
	}
}

// B1 and A2 wait 45 s on every image, and the note says the 30 to 39 s were measured on IOS XE.
func TestL98OwnWaitFactSaysWhereItWasMeasured(t *testing.T) {
	f := l98OwnWaitFact("A2", 45*time.Second)
	for _, want := range []string{"waited 45s", "30 to 39 s", "measured on IOS XE (L88)", "EOS's own time is not measured"} {
		if !strings.Contains(f, want) {
			t.Errorf("no %q in %q", want, f)
		}
	}
}

// A console that asked for nothing is not said to have had a wrong password typed.
func TestL98OpenLabelledSaysNothingWasTyped(t *testing.T) {
	s := l98OpenLabelled(l98Step{Label: "after `aaa new-model` alone, break-glass with a wrong password on the console", Result: "in", Level: 1, Note: l98AskedWords(nil)}, "the first time")
	if !strings.Contains(s.Label, "the console was open at level 1 before anything was typed (looked at the first time)") || strings.Contains(s.Label, "wrong password") {
		t.Errorf("%q", s.Label)
	}
	typed := l98OpenLabelled(l98Step{Label: "a wrong password", Result: "in", Level: 1, Note: l98AskedWords([]string{"a user name", "a password"})}, "x")
	if typed.Label != "a wrong password" {
		t.Errorf("a typed password was relabelled: %q", typed.Label)
	}
}

// docker top lists a container's processes with their host process ids; the container's own root process is the one whose
// parent is not in the list. Anything that cannot be read gives 0, the same as no container.
func TestL98RootPIDFromDockerTop(t *testing.T) {
	for _, c := range []struct {
		name, out string
		want      int
	}{
		{"one process", "PID PPID\n4242 1\n", 4242},
		{"several, with children", "PID PPID\n4242 1\n4300 4242\n4301 4300\n4302 4242\n", 4242},
		{"the root is not first", "PID PPID\n4301 4300\n4300 4242\n4242 1\n", 4242},
		{"columns padded", "PID                 PPID\n4242                1\n4300                4242\n", 4242},
		{"a header only", "PID PPID\n", 0},
		{"nothing", "", 0},
		{"garbage", "no such container\nexit\n", 0},
		{"a row that is not numbers", "PID PPID\nabc def\n", 0},
		{"a pid that is the machine's own init", "PID PPID\n1 0\n", 0},
	} {
		if got := l98RootPID(c.out); got != c.want {
			t.Errorf("%s: l98RootPID = %d, want %d", c.name, got, c.want)
		}
	}
}
