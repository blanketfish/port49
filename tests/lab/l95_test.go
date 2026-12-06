//go:build lab

package lab

// L95 (spec §15 L95, issue #107): when port49d idle-closes XR's held single-connect
// TLS connection and XR writes its next request on it, does XR resend on a new
// connection, can a command authorization or accounting record be lost or delayed,
// and does the reset count toward a dead mark or a fall to local?
//
//	PORT49_L95=1 PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL95$'
//
// idle_timeout stays at port49d's default, 30 s. The close is placed from port49's
// own records (l95Due) and graded from the header-only capture (l95Closed): the
// offset is the boundary request's typed time less the server FIN. No TLS body is
// decoded and no key is logged. Evidence goes to tests/lab/evidence/L95-cisco_xrd/.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

// l95Cell is what one cell's body leaves for grading.
type l95Cell struct {
	plans  []l95Plan
	dues   []time.Time
	anchor []int // typed index of each cycle's anchor
	bound  []int // typed index of each cycle's boundary request
	typed  []l80Typed
	off    int64
}

func TestL95(t *testing.T) {
	if os.Getenv("PORT49_L95") != "1" {
		t.Skip("PORT49_L95=1 with PORT49_LAB_PLATFORMS=xrd261")
	}
	if root == "" {
		r, err := repoRoot()
		if err != nil {
			t.Fatalf("INVALID: repo root: %v", err)
		}
		root = r
	}
	if dirty, err := qualTreeDirty(root); err != nil || dirty != "" {
		t.Fatalf("INVALID: the tree is not clean (%v):\n%s\ncommit or remove it first", err, dirty)
	}
	sel, _, err := platformSelection()
	if err != nil || len(sel) != 1 || sel[0].sel != "xrd261" || strings.TrimSpace(os.Getenv("PORT49_LAB_PLATFORMS")) != "xrd261" {
		t.Fatalf("INVALID: PORT49_LAB_PLATFORMS must be exactly xrd261 (%v)", err)
	}
	p, err := l94PlatformFor(sel[0].sel)
	if err != nil {
		t.Fatal(err)
	}
	// The lab is taken before anything is built: a build replaces bin/port49d.
	if err := labOccupyForRun(labLockPath, fmt.Sprintf("l95 pid %d", os.Getpid())); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	if err := labGuardAt(l66StopSentinel, "/", l66DiskFloorMB); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	bin := filepath.Join(root, "bin", "port49d")
	vcs, err := buildPort49dAt(root, "HEAD", os.TempDir(), bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := labSetcap(bin); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	if err := l94StandardBin(bin); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	evDir := filepath.Join(root, "tests/lab/evidence", "L95-"+p.Name)

	l := labFor(t, sel[0])
	// L95 is closed: a rerun overwrites its evidence only when PORT49_LAB_REMEASURE names it.
	l.guardClosed(t, "L95")
	q := newQualEnv(t, l)
	q.guard()
	if err := testpki.WriteLab(filepath.Join(root, slicePKIDir), sliceEmail, time.Now()); err != nil {
		t.Fatal(err)
	}
	q.cfg = q.config()
	if err := l.stopDaemon(); err != nil {
		t.Fatal(err)
	}
	q.startDaemon(q.cfg)
	defer q.restoreDaemon()
	q.start = l.mark()
	q.login()
	defer q.stopAgent()
	e := newL73Env(t, l, l73Dialects[p.Name])
	q.e = e
	if !e.helpProbe() {
		t.Fatal("INVALID: no RFC 9887 client")
	}
	q.guard()
	e.enrol()
	e.port = l73TLSPort
	daemon := l73Daemon{Intermediates: e.files["inter.pem"], DefaultIdle: true}
	q.tlsDaemon(e, "l95", daemon)
	q.guard()
	creds := &l94Creds{q: q}

	dev := e.base()
	dev.SingleConnection = true
	e.configure(dev)
	defer e.configure(e.base()) // the device goes back to per-request whatever the run's end
	q.login()
	e.ready("l95")

	var stops, findings []string
	for _, kind := range []string{"cmd", "exit"} {
		name := "l95_" + kind
		e.guard()
		e.settle()
		var (
			cell    = l95Cell{plans: l95Plans(kind)}
			sum     strings.Builder
			conns   []l73Conn
			pre     []l73Conn
			cleanAt time.Time
			stale   []string
			recs    []map[string]any
			locals  int
		)
		fmt.Fprintf(&sum, "L95, cell %s, %s (%s) over RFC 9887, idle_timeout default %s, %d cycles\n", kind, p.Sel, l.p.version, l80DefaultIdle, len(cell.plans))
		fmt.Fprintf(&sum, "port49d: %s vcs.revision=%s vcs.modified=%v\n", filepath.Base(bin), vcs.recorded().Revision, vcs.Modified)

		// login is one token session, retried while the device answers locally.
		login := func(i int) *cliConn {
			qc, n, err := l94LoginRetried(t, l, creds.mint, i)
			if err != nil {
				t.Fatal(err)
			}
			locals += n
			if _, err := qc.expect(120*time.Second, l94Prompts(l)...); err != nil {
				qc.Close()
				t.Fatalf("INVALID: session %d gave no prompt", i)
			}
			return qc
		}
		add := func(x l80Typed) int {
			cell.typed = append(cell.typed, x)
			fmt.Fprintf(&sum, "  s%d %-14q took=%.2fs denied=%v err=%v at=%s\n", x.Session, x.Command, x.Took, x.Denied, x.Err, l80Clock(x.At))
			return len(cell.typed) - 1
		}
		// place waits until the close is due and then the plan's offset, from the anchor's records.
		place := func(plan l95Plan, anchorAt time.Time, off int64) time.Time {
			time.Sleep(2 * time.Second)
			var evs []l94Event
			for _, ev := range l94Events(l.recordsSince(off)) {
				if !ev.TS.Before(anchorAt) {
					evs = append(evs, ev)
				}
			}
			due, ok := l95Due(evs, l80DefaultIdle)
			if !ok {
				t.Fatalf("INVALID: no port49 record for the anchor command of a %s cycle", kind)
			}
			time.Sleep(time.Until(due.Add(plan.Offset)))
			return due
		}

		body := func() {
			q.tlsDaemon(e, "l95", daemon)
			q.login()
			if l94ReachAfterRestart(e.d) {
				readyConns := e.ready(name + "-debug")
				fmt.Fprintf(&sum, "readiness probe connections after debug went on, before the cell (not in the cell's tls connections): %d\n", len(readyConns))
			}
			read := func() (float64, bool) { return e.metric(qualConnectionsOpen) }
			q.cell(name)
			refBefore := l94Refusals(l94MetricsText(t))
			stop := e.capture(name)
			var err error
			if cleanAt, err = l94WaitClean(read, l80CleanPolls, time.Sleep, time.Now); err != nil {
				stop()
				t.Fatal(err)
			}
			cell.off = l.mark()
			var qc *cliConn
			if kind == "cmd" {
				qc = login(0)
				defer qc.Close()
			}
			for i, plan := range cell.plans {
				off := l.mark()
				if kind == "exit" {
					qc = login(i)
				}
				a := l94Type(l, qc, i, "show version")
				cell.anchor = append(cell.anchor, add(a))
				due := place(plan, a.At, off)
				cell.dues = append(cell.dues, due)
				if kind == "cmd" {
					cell.bound = append(cell.bound, add(l94Type(l, qc, 0, plan.Boundary)))
					continue
				}
				x := l80Typed{Session: i, Command: "exit", At: time.Now()}
				qc.send("exit")
				time.Sleep(3 * time.Second)
				x.Done = time.Now()
				qc.Close()
				cell.bound = append(cell.bound, add(x))
			}
			time.Sleep(10 * time.Second)
			recs = l.waitForRecords(cell.off, 30*time.Second, func(rs []map[string]any) bool {
				if kind != "exit" {
					return true
				}
				evs := l94Events(rs)
				for _, bi := range cell.bound {
					if l95ExitStop(evs, cell.typed[bi].At, cell.typed) == nil {
						return false
					}
				}
				return true
			})
			conns = stop()
			refAfter := l94Refusals(l94MetricsText(t))
			if conns, pre, err = l94SinceClean(conns, cleanAt); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(e.capDir, name+".pcap"))
			if err != nil {
				t.Fatalf("INVALID: %v", err)
			}
			if stale, err = l94OlderThanCapture(raw, e.l.p.addr, l73TLSPort, cleanAt, l94RefusalMovesAcross(refBefore, nil, refAfter)); err != nil {
				t.Fatal(err)
			}
			if err := e.l.stopDaemon(); err != nil {
				t.Errorf("stopping port49d after %s: %v", kind, err)
			}
		}
		kept, rawLines, capErr := l94DeviceDebug(t, e, p.Family, kind, creds.secrets, body)
		fmt.Fprintf(&sum, "debug: %d device log lines, kept %d\n", rawLines, ddArmLineCount(deviceDebugKept(kept)))
		if capErr != nil {
			fmt.Fprintf(&sum, "debug capture error: %v\n", capErr)
		}
		q.login()

		// Grade.
		evs := l94Events(recs)
		var recorded []string
		for _, r := range recs {
			if r["event"] == "authorize_command" {
				recorded = append(recorded, qualVector(r))
			}
		}
		l80Ask(cell.typed, recorded)
		l80Reasons(cell.typed, recs)
		matched := l94Match(cell.typed, evs)
		cycles := make([]l95Cycle, len(cell.plans))
		for i, plan := range cell.plans {
			c := &cycles[i]
			c.Plan, c.Due = plan, cell.dues[i]
			x := cell.typed[cell.bound[i]]
			var rec *l94Event
			if kind == "cmd" {
				rec = matched[cell.bound[i]]
			} else {
				win := evs
				if i+1 < len(cell.plans) {
					next := cell.typed[cell.bound[i+1]].At
					win = slices.DeleteFunc(slices.Clone(evs), func(ev l94Event) bool { return !ev.TS.Before(next) })
				}
				rec = l95ExitStop(win, x.At, cell.typed)
			}
			closed := l95Closed(conns, c.Due)
			done := x.Done
			if done.IsZero() {
				done = x.At
			}
			c.Marks = l95Marks(kept, x.At.Add(-l95MarkBefore), done.Add(l95MarkAfter), x.At.Year())
			l95Grade(c, x, rec, closed, conns)
		}
		fmt.Fprintf(&sum, "logins the device answered locally before one reached port49d: %d\n", locals)
		sum.WriteString("cycles:\n")
		for i, c := range cycles {
			marks := "none"
			if len(c.Marks) > 0 {
				var ms []string
				for k, v := range c.Marks {
					ms = append(ms, fmt.Sprintf("%s=%d", k, v))
				}
				slices.Sort(ms)
				marks = strings.Join(ms, ",")
			}
			fmt.Fprintf(&sum, "  %2d planned %+.2fs graded %+.2fs verdict=%s latency=%.2fs wrote_after_fin=%v reset_write=%v new_conn=%v marks=%s\n",
				i+1, c.Plan.Offset.Seconds(), c.Offset, c.Verdict, c.LatencyS, c.WroteAfterFIN, c.ResetWrite, c.NewConn, marks)
		}
		fmt.Fprintf(&sum, "tls connections: %d; clean point: %s\n", len(conns), l80Clock(cleanAt))
		for _, cn := range conns {
			sum.WriteString("  " + l80ConnLine(cn) + "\n")
		}
		for _, cn := range pre {
			sum.WriteString("  excluded: closed before the clean point: " + l80ConnLine(cn) + "\n")
		}
		sum.WriteString("port49 records:\n")
		for _, ln := range l80Timeline(recs) {
			sum.WriteString("  " + ln + "\n")
		}
		// Stops and evidence come first: a local fall is reported even when the
		// window was missed (INVALID, below).
		invalid := l95Invalid(kind, cycles)
		if invalid != "" {
			sum.WriteString("INVALID: " + invalid + "\n")
		}
		cellStops := l95Stops(cycles, cell.typed, evs)
		cellFindings := append(l95Findings(cycles), prefixAll(kind+": ", stale)...)
		for _, s := range cellStops {
			sum.WriteString(s + "\n")
		}
		for _, f := range cellFindings {
			sum.WriteString(f + "\n")
		}
		stops = append(stops, prefixAll(kind+" ", cellStops)...)
		findings = append(findings, prefixAll(kind+" ", cellFindings)...)

		cj, _ := json.MarshalIndent(cycles, "", "  ")
		tj, _ := json.MarshalIndent(cell.typed, "", "  ")
		nj, _ := json.MarshalIndent(append([]l73Conn{}, conns...), "", "  ")
		files := map[string]string{
			kind + "-summary.txt": l80Filter(sum.String()),
			kind + "-cycles.json": string(cj),
			kind + "-typed.json":  string(tj),
			kind + ".tls.json":    string(nj),
			kind + "-debug.txt":   kept,
		}
		if len(pre) > 0 {
			pj, _ := json.MarshalIndent(pre, "", "  ")
			files[kind+"-preclean.tls.json"] = string(pj)
		} else if err := os.Remove(filepath.Join(evDir, kind+"-preclean.tls.json")); err != nil && !os.IsNotExist(err) {
			t.Fatal(err) // an earlier run's would speak for this one
		}
		raw := map[string][]byte{}
		for n, b := range files {
			raw[n] = []byte(b)
			if strings.HasSuffix(n, ".json") {
				if hits := l73SummaryLeaks(b); len(hits) > 0 {
					t.Fatalf("INVALID: %s holds %v; nothing written", n, hits)
				}
			}
		}
		if bad := qualGate(raw, creds.secrets()); len(bad) > 0 {
			t.Fatalf("INVALID: nothing written:\n  %s", strings.Join(bad, "\n  "))
		}
		l94WriteEvidence(t, evDir, files, creds.secrets())
		if invalid != "" {
			msg := "INVALID: " + invalid + " (evidence is written)"
			if len(stops) > 0 {
				msg += "\nSTOP lines to read first:\n" + strings.Join(stops, "\n")
			}
			t.Fatal(msg)
		}
	}
	if len(findings) > 0 {
		t.Logf("FINDINGS:\n%s", strings.Join(findings, "\n"))
	}
	if len(stops) > 0 {
		t.Fatalf("STOP (report before the note; evidence is written):\n%s", strings.Join(stops, "\n"))
	}
}
