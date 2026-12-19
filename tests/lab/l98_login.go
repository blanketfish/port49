package lab

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The login a cell makes after the inventory changed (B1, A2) is tried in steps, each with its own time limit, and every try that
// fails is written down: which step failed, how long it took, what the SSH client said, and how busy the lab machine and the
// router were. The pure part is here: the names of the steps, the sentence per try, and the readings of /proc.

// The steps of one SSH login, in the order they are taken. A try that fails says which.
const (
	l98StageTCP       = "tcp_connect"   // the TCP connection to the router's SSH port
	l98StageBanner    = "ssh_banner"    // the router's SSH banner: the TCP connection was taken and nothing came
	l98StageHandshake = "ssh_handshake" // the key exchange and the authentication, short of a refusal
	l98StageLogin     = "login"         // the router refused the user name or the password
	l98StageSession   = "session"       // the login was accepted and the session, the terminal or the shell did not open
	l98StagePrompt    = "prompt"        // the shell opened and showed no prompt
)

// l98LoginTry is one try of the login.
type l98LoginTry struct {
	N     int
	At    time.Duration // from the start of the first try
	Took  time.Duration
	Stage string // "" when the try gave a session
	Err   string // the SSH client's error, masked and on one line
}

// l98StageWords says in plain words what the stage that failed was.
func l98StageWords(stage string) string {
	switch stage {
	case l98StageTCP:
		return "the TCP connection to the router's SSH port did not open"
	case l98StageBanner:
		return "the router accepted the TCP connection and sent no SSH banner"
	case l98StageHandshake:
		return "the SSH handshake began and did not finish"
	case l98StageLogin:
		return "the router refused the user name or password"
	case l98StageSession:
		return "the login was accepted, and the session did not open"
	case l98StagePrompt:
		return "the session opened and showed no prompt"
	case "":
		return "the login worked"
	}
	return "the login failed at an unknown step"
}

// l98LoginTryFact is the note's sentence for one try: when it began, how long it took, the step that failed, the client's words,
// and what the machine and the router were doing.
func l98LoginTryFact(label string, t l98LoginTry, load string) string {
	s := fmt.Sprintf("%s, login try %d, %s after the first, took %s: %s", label, t.N, t.At.Round(time.Second), t.Took.Round(100*time.Millisecond), l98StageWords(t.Stage))
	if t.Err != "" {
		s += fmt.Sprintf(" (the SSH client said: %s)", t.Err)
	}
	s += "."
	if load != "" {
		s += " " + load
	}
	return s
}

// l98ParseLoadavg reads the 1 and 5 minute load from the text of /proc/loadavg.
func l98ParseLoadavg(raw string) (load1, load5 string, ok bool) {
	f := strings.Fields(raw)
	if len(f) < 3 {
		return "", "", false
	}
	if _, err := strconv.ParseFloat(f[0], 64); err != nil {
		return "", "", false
	}
	return f[0], f[1], true
}

// l98Proc is one process as /proc/<pid>/stat shows it: the program name (no arguments), the parent, and the CPU time used so far
// in clock ticks.
type l98Proc struct {
	Comm  string
	Ppid  int
	Ticks uint64
}

// l98ParseProcStat reads the text of /proc/<pid>/stat. The program name sits in parentheses and may hold spaces and
// parentheses, so it is cut at the last closing one.
func l98ParseProcStat(raw string) (pid int, p l98Proc, ok bool) {
	open, last := strings.Index(raw, " ("), strings.LastIndex(raw, ")")
	if open < 0 || last < open {
		return 0, l98Proc{}, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(raw[:open]))
	if err != nil {
		return 0, l98Proc{}, false
	}
	f := strings.Fields(raw[last+1:])
	// After the name: state, ppid, ... utime is the 12th and stime the 13th field of what is left.
	if len(f) < 13 {
		return 0, l98Proc{}, false
	}
	ppid, e1 := strconv.Atoi(f[1])
	ut, e2 := strconv.ParseUint(f[11], 10, 64)
	st, e3 := strconv.ParseUint(f[12], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil {
		return 0, l98Proc{}, false
	}
	return pid, l98Proc{Comm: raw[open+2 : last], Ppid: ppid, Ticks: ut + st}, true
}

// l98Under says whether pid is root or one of its descendants.
func l98Under(procs map[int]l98Proc, pid, root int) bool {
	for i := 0; i < 64 && pid > 1; i++ {
		if pid == root {
			return true
		}
		pid = procs[pid].Ppid
	}
	return pid == root
}

// l98CPUWords says how much of one CPU the router's qemu process used between two readings, and which other process used the most.
// root is the container's first process (0 when unknown, then any qemu counts). Program names only, never arguments.
func l98CPUWords(before, after map[int]l98Proc, gap time.Duration, root int) string {
	const hz = 100.0 // clock ticks per second on Linux
	type use struct {
		comm string
		pct  float64
	}
	var qemu *use
	var others []use
	for pid, a := range after {
		b, seen := before[pid]
		if !seen || gap <= 0 || a.Ticks < b.Ticks {
			continue // a reused process id has fewer ticks than the one before: nothing to subtract
		}
		pct := float64(a.Ticks-b.Ticks) / hz / gap.Seconds() * 100
		if strings.HasPrefix(a.Comm, "qemu") && (root == 0 || l98Under(after, pid, root)) {
			if qemu == nil || pct > qemu.pct {
				qemu = &use{a.Comm, pct}
			}
			continue
		}
		others = append(others, use{a.Comm, pct})
	}
	sort.Slice(others, func(i, j int) bool { return others[i].pct > others[j].pct })
	var parts []string
	if qemu != nil {
		parts = append(parts, fmt.Sprintf("the router's %s used %.0f%% of one CPU", qemu.comm, qemu.pct))
	} else {
		parts = append(parts, "the router's qemu process was not found")
	}
	if len(others) > 0 {
		parts = append(parts, fmt.Sprintf("the largest other process was %s at %.0f%%", others[0].comm, others[0].pct))
	}
	return strings.Join(parts, "; ")
}

// l98LoadWords is the sentence about the machine at one try.
func l98LoadWords(load1, load5, cpu string) string {
	var parts []string
	if load1 != "" {
		parts = append(parts, fmt.Sprintf("the lab machine's load was %s (1 minute) and %s (5 minutes)", load1, load5))
	}
	if cpu != "" {
		parts = append(parts, cpu)
	}
	if len(parts) == 0 {
		return ""
	}
	return "At this try " + strings.Join(parts, "; ") + "."
}

// l98RootPID reads `docker top <name> -eo pid,ppid`: the container's root process is the one whose parent is not among the
// listed processes. 0 when nothing can be read, and for pid 1 (the machine's own init is never a container's root). A process
// started with docker exec has a parent outside the list too, and the first one listed is taken: the sentence it feeds (the load
// after a slow login) is then a little less exact, and nothing typed or graded uses it.
func l98RootPID(out string) int {
	type row struct{ pid, ppid int }
	var rows []row
	listed := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue // the header, or text that is not a process
		}
		rows = append(rows, row{pid, ppid})
		listed[pid] = true
	}
	for _, r := range rows {
		if !listed[r.ppid] && r.pid > 1 {
			return r.pid
		}
	}
	return 0
}
