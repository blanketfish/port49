//go:build lab

package lab

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestL104 is spec section 15's L104 on IOS XE: etcd reaches its quota under a running port49d, and the stores page's commands
// make room. One deploy, about 25 minutes after the boot. Needs no sudo beyond the capture's and the second bridge address's, and
// changes no firewall rule. Run by the lab owner: make lab-l104.
func TestL104(t *testing.T) {
	if os.Getenv("PORT49_L88_TLS") != "" || os.Getenv("PORT49_L88_XR_VRF") != "" || os.Getenv("PORT49_L88_CELLS") != "" {
		t.Fatal("INVALID: L104 is plain TCP in the default VRF, whole (unset PORT49_L88_TLS, PORT49_L88_XR_VRF and PORT49_L88_CELLS)")
	}
	if err := l104CheckEnv(os.Getenv("PORT49_LAB_ETCD_BIN"), os.Environ()); err != nil {
		t.Fatalf("INVALID: %v", err)
	}
	var chosen []platform
	for _, p := range l88Start(t, "TestL104 pid "+strconv.Itoa(os.Getpid())) {
		if p.name == "cisco_iosxe" && p.sel == "iosxe" {
			chosen = append(chosen, p)
		}
	}
	if len(chosen) != 1 {
		t.Fatalf("INVALID: TestL104 runs Catalyst 8000V 17.13.01a only (PORT49_LAB_PLATFORMS=iosxe); the selection names %d of them", len(chosen))
	}
	p := chosen[0]
	t.Run(p.name, func(t *testing.T) {
		l := labFor(t, p)
		l.guardClosed(t, "L104")
		l88RunAs(t, l, l88Variant{id: "L104", noteName: "L104-" + p.name + ".md", noDebug: true, noFacts: true,
			cells: func(e *l88Env) {
				stopCap := e.l.capture(e.t, "L104")
				e.n.capture(e.l.evidencePath)
				defer stopCap()
				block, err := l104Block(filepath.Join(root, "docs", "site", "troubleshoot", "etcd.md"))
				if err != nil {
					e.t.Fatalf("INVALID: %v", err)
				}
				rig := l104Setup(e)
				e.n.fact("etcd " + l104Version(rig) + " with --quota-backend-bytes=" + strconv.Itoa(l104Quota) +
					" and no auto-compaction; the fill overwrote one key, " + l104FillKey + ", outside port49's prefix, with 512 KiB of random bytes until etcd said " +
					"\"database space exceeded\"")
				e.n.fact("the recovery commands are the block of docs/site/troubleshoot/etcd.md (#etcd-make-room), run with sh and etcdctl's ETCDCTL_* " +
					"variables naming the member as its root: `" + strings.Join(block, "`; `") + "`")
				e.n.fact("a time in a cell is seen by a poll of port49d's stderr every 0.1 s (0.25 s in cell W's wait): to about 0.1 s, and a " +
					"request that starts near the close line may be put on the wrong side of it by one poll")
				x := &l104Run{rig: rig, block: block, mask: e.n.mask}
				out := x.run()
				for _, c := range out.Cells {
					e.n.cell(c.ID, c.Verdict, c.Obs, "")
				}
				for _, f := range out.Facts {
					e.n.fact(f)
				}
				for _, problem := range out.Problems() {
					e.t.Errorf("%s; the note says so", e.n.mask(problem))
				}
			}})
	})
}

// l104Version is the member's own version, from endpoint status: the server, not the etcdctl client.
func l104Version(r *l104Real) string {
	out, err := r.re.ctl("endpoint", "status", "-w", "json")
	if err != nil {
		return "(version unknown: " + oneLine(err.Error()) + ")"
	}
	var st []struct {
		Status struct {
			Version string `json:"version"`
		} `json:"Status"`
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil || len(st) != 1 || st[0].Status.Version == "" {
		return "(version unknown)"
	}
	return st[0].Status.Version
}
