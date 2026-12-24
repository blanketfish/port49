//go:build linux

package port49d

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/decision"
)

// Someone removes a device and adds it again with another site, with a restart of port49d in between. People get access to it,
// so that counts for the ticket, with inventory_file and with the service alike. Adding a device never counts.
func TestADeviceRemovedAndAddedWithAnotherSiteCountsAcrossARestart(t *testing.T) {
	const scopes = "platform_set: 1.0.0\nscopes: [{name: all_devices, match: {}}"
	withSite := func(policy string) string {
		out := strings.Replace(policy, scopes, scopes+", {name: dc1, match: {site: dc1}, attached_roles: {humans: [more]}}", 1)
		out = strings.Replace(out, "roles: [", "roles: [{name: more, permit: [clear **]}, ", 1)
		if strings.Count(out, "dc1") != 2 || !strings.Contains(out, "{name: more,") {
			t.Fatalf("the policy has another shape now:\n%s", policy)
		}
		return out
	}
	leaf9 := func(site string) admission.Device {
		return admission.Device{Name: "leaf9", Platform: "arista_eos", Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.9")},
			Transport: admission.TransportTCP, Attributes: map[string]string{"site": site}}
	}
	const others = "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [10.0.0.1], key_ref: lab_key}\n"
	const line = "  - {name: leaf9, platform: arista_eos, addresses: [10.0.0.9], key_ref: lab_key, attributes: {site: "

	// The site "renamed" is leaf9 under another name, in dc1.
	renamed := func(text string) string {
		return strings.NewReplacer("name: leaf9", "name: leaf9b", "site: renamed", "site: dc1").Replace(text)
	}

	type side struct {
		*reloadRig
		give func(site string) // "" is the inventory without leaf9
	}
	seq := int64(0)
	for name, start := range map[string]func(t *testing.T) side{
		"inventory_file": func(t *testing.T) side {
			rig := newReloadRig(t, withSite(minimalPolicy))
			return side{rig, func(site string) {
				body := others
				if site != "" {
					entry := line + site + "}}\n"
					if site == "renamed" {
						entry = renamed(entry)
					}
					body += entry
				}
				rig.writeInventory(t, body)
				rig.pollTwice()
			}}
		},
		"the service": func(t *testing.T) side {
			body := withSite(groupedPolicy)
			rig := newServiceRig(t, body)
			return side{rig.reloadRig, func(site string) {
				var extra []admission.Device
				if site != "" {
					d := leaf9(site)
					if site == "renamed" {
						d.Name, d.Attributes["site"] = "leaf9b", "dc1"
					}
					extra = append(extra, d)
				}
				seq++
				rig.receive(rig.doc(t, seq, body, 1, extra...))
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(safeDir(t), "baseline.json")
			var log syncBuffer
			run := func(give func(side)) side {
				s := start(t)
				s.b.Log = decision.NewJSONLines(&log)
				s.r.log = s.b.Log
				s.r.cfg.MaxRemovedPercent = 100
				give(s)
				return s
			}
			joined := func(s side) float64 {
				return testutil.ToFloat64(s.m.InventoryChanges.WithLabelValues("scope_joined"))
			}
			first := run(func(s side) {
				s.r.baseline = path
				s.give("")
				s.give("dc2")
				if n := joined(s); n != 0 {
					t.Errorf("a new device counted %v", n)
				}
				s.give("")
			})
			// The next run is on the inventory without leaf9 when it starts.
			next := run(func(s side) {
				s.give("")
				s.now = first.now.Add(time.Hour)
				s.r.baseline = path
				s.diffAtStart()
			})
			mark := len(log.String())
			next.give("dc1")
			if n := joined(next); n != 1 {
				t.Errorf("counted %v, want 1: %s%s", n, next.out.String(), log.String()[mark:])
			}
			for _, want := range []string{`"kind":"device_added"`, `"kind":"scope_joined","scope":"dc1"`} {
				if !strings.Contains(log.String()[mark:], want) {
					t.Errorf("no record %s: %s", want, log.String()[mark:])
				}
			}
			// Known again: the next edit is judged against this one.
			next.give("dc2")
			next.give("dc1")
			if n := joined(next); n != 2 {
				t.Errorf("counted %v after another edit, want 2", n)
			}

			// Removed, then a restart, then the same address under a new name.
			next.give("")
			last := run(func(s side) {
				s.give("")
				s.now = next.now.Add(time.Hour)
				s.r.baseline = path
				s.diffAtStart()
			})
			mark = len(log.String())
			last.give("renamed")
			if n := testutil.ToFloat64(last.m.InventoryChanges.WithLabelValues("address_reused")); n != 1 || joined(last) != 0 {
				t.Errorf("address_reused counted %v and scope_joined %v, want 1 and 0: %s", n, joined(last), log.String()[mark:])
			}
			if want := `"address":"10.0.0.9","from":"leaf9","to":"leaf9b"`; !strings.Contains(log.String()[mark:], want) {
				t.Errorf("no record with %s: %s", want, log.String()[mark:])
			}
		})
	}
}
