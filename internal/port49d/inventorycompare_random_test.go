//go:build linux

package port49d

import (
	"crypto/ed25519"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
)

// TestCompareJudgesEveryRandomListAsTheReloadDoes gives a port49d, from an inventory file or from the service, nine random lists in turn:
// removals approved and not, lists in between that it never sees, devices added, keys changed, a sequence restored, held removals, sources
// that can't be read, another policy, an older list again, and restarts. Before each list `port49d inventory compare` judges it, then the
// real reload takes or refuses it, and the two must agree. What compare does not know, and so is not tested: a policy edit that still
// waits (a reload then tries both files together, so it may take a list that compare refuses, which is the safe side), and limits edited
// in port49d.yaml without a SIGHUP. It runs the seeds 1 to 40 (360 lists), prints the seed and the steps of a disagreement, and
//
//	P49_RANDOM_RUNS=400 P49_RANDOM_FIRST=41 go test -count=1 -run '^TestCompareJudgesEveryRandom' ./internal/port49d
//
// runs others.
func TestCompareJudgesEveryRandomListAsTheReloadDoes(t *testing.T) {
	runs, first := 40, 1
	if n, _ := strconv.Atoi(os.Getenv("P49_RANDOM_RUNS")); n > 0 {
		runs = n
	}
	if n, _ := strconv.Atoi(os.Getenv("P49_RANDOM_FIRST")); n > 0 {
		first = n
	}
	seen, bad := map[string]int{}, map[string]string{}
	for seed := first; seed < first+runs; seed++ {
		rng := rand.New(rand.NewSource(int64(seed)))
		onFile := rng.Intn(4) == 0
		n := []int{10, 20, 40}[rng.Intn(3)]
		fleet := atSite("room", 1, n)
		rig := compareRigWith(t, onFile, fleet, sitePolicy)
		seq, log := int64(1), []string{}
		var approved []bundle.ApprovedRemoval
		var history []received
		cur := fleet
		for step := 0; step < 9; step++ {
			rig.now = rig.now.Add([]time.Duration{time.Second, time.Minute, 2 * time.Hour}[rng.Intn(3)])
			what := ""
			next := append([]admission.Device(nil), cur...)
			published := rig.now.Truncate(time.Second)
			// remove some, approved or not; the service may publish lists that port49d never sees
			missed := rng.Intn(3)
			for m := 0; m <= missed; m++ {
				k := rng.Intn(4)
				if len(next) > k+2 && k > 0 {
					ok := rng.Intn(2) == 0
					for _, d := range next[:k] {
						if ok {
							approved = slices.DeleteFunc(approved, func(a bundle.ApprovedRemoval) bool { return a.Device == d.Name })
							approved = append(approved, bundle.ApprovedRemoval{Device: d.Name, How: bundle.Removed, At: published.Add(-time.Duration(missed-m) * time.Second)})
						}
					}
					what += fmt.Sprintf("remove %d approved %v; ", k, ok)
					next = next[k:]
				}
				if rng.Intn(3) == 0 {
					a := rng.Intn(12)
					for i := 0; i < a; i++ {
						name := 100 + step*40 + m*12 + i
						d := deviceAt(fmt.Sprintf("n%d", name), netip.AddrFrom4([4]byte{10, 7, byte(name >> 8), byte(name)}).String())
						d.Attributes = map[string]string{"site": "room"}
						next = append(next, d)
					}
					what += fmt.Sprintf("add %d; ", a)
				}
				seq++
			}
			if rng.Intn(3) == 0 {
				k := 1 + rng.Intn(6)
				for i := len(next) - 1; i >= 0 && k > 0; i, k = i-1, k-1 {
					d := next[i]
					d.Attributes = map[string]string{"site": []string{"room", "core"}[rng.Intn(2)]}
					next[i] = d
				}
				what += "keys; "
			}
			var held []string
			if rng.Intn(4) == 0 {
				held = []string{next[rng.Intn(len(next))].Name}
			}
			docSeq, pol := seq, sitePolicy
			switch rng.Intn(6) {
			case 0:
				docSeq = 1 + int64(rng.Intn(int(seq)))
				seq = docSeq
				what += fmt.Sprintf("restored to %d; ", docSeq)
			case 1:
				pol = sitePolicy + "# other\n"
				what += "another policy; "
			}
			approved = slices.DeleteFunc(approved, func(a bundle.ApprovedRemoval) bool {
				return slices.ContainsFunc(next, func(d admission.Device) bool { return d.Name == a.Device })
			})
			d := rig.docOf(t, docSeq, published, pol, next, approved, held)
			if rng.Intn(6) == 0 {
				d = rig.unread(t, d)
				what += "unread; "
			}
			if len(history) > 0 && rng.Intn(8) == 0 {
				d = history[rng.Intn(len(history))]
				what += "an older list again; "
			}
			history = append(history, d)
			keys := []ed25519.PublicKey{rig.pub}
			have := compareHave{old: rig.b.Policy.Load(), firstFile: rig.r.onFile}
			if !rig.r.onFile {
				p, err := readPersisted(rig.cfg.InventoryService.StateDir, keys)
				if err != nil || p == nil {
					t.Fatal(p, err)
				}
				have.inForce = p
				have.wentBack, _ = readWentBack(rig.cfg.InventoryService.StateDir, p.Doc.Sequence)
			}
			j := judgeCompare(rig.r.cfg, have, keys, d.raw, rig.now)
			same := d.etag == rig.r.inForce
			rig.r.docRefused = "" // a list refused before is judged again
			rig.receive(d)
			took := rig.r.inForce == d.etag
			log = append(log, fmt.Sprintf("step %d onFile %v seq %d held %v: %s took %v, compare refusal %v", step, onFile, docSeq, held, what, took, j.refusal))
			kind := fmt.Sprintf("same %v took %v compare-accepts %v", same, took, j.refusal == nil)
			seen[kind]++
			if took != (j.refusal == nil) && bad[kind] == "" {
				bad[kind] = fmt.Sprintf("seed %d\n  %s", seed, strings.Join(log, "\n  "))
			}
			if took {
				cur = next
				if same {
					cur = rig.b.Policy.Load().Devices()
				}
			}
			if rng.Intn(5) == 0 && !rig.r.onFile {
				rig.restart(t)
				rig.cfg = rig.r.cfg
				log = append(log, "restart")
			}
		}
	}
	for k, v := range bad {
		t.Errorf("%s:\n%.2500s", k, v)
	}
	t.Log(seen)
}
