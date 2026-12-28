//go:build lab

package lab

import (
	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/sot"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemovalsSessionDeletesOnlyItsOwnDevices(t *testing.T) {
	for _, ok := range []string{"leaf-002", "leaf-110", "leaf-120"} {
		if err := removalsGuardDelete(ok); err != nil {
			t.Errorf("%s is one of the run's seeded devices: %v", ok, err)
		}
	}
	for _, bad := range []string{"leaf-01", "fw-01", "leaf-110 ", "leaf-1100", "", "leaf-1a0", "../leaf-110"} {
		err := removalsGuardDelete(bad)
		if err == nil || !strings.Contains(err.Error(), "only the run's own seeded devices") {
			t.Errorf("deleting %q must be refused with a sentence that says why, got %v", bad, err)
		}
	}
}

func TestRemovalsSessionCreatesOnlyLeafNames(t *testing.T) {
	if err := removalsGuardCreate("leaf-201"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"leaf-01", "fw-01", "leaf-20", "leaf-2010", "x"} {
		if err := removalsGuardCreate(bad); err == nil {
			t.Errorf("creating %q must be refused", bad)
		}
	}
}

func TestRemovalsSessionRefusesAStackOffThisHost(t *testing.T) {
	if err := removalsGuardURL("http://127.0.0.1:18080"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"http://netbox.example.com", "http://10.0.0.5:8080", "http://127.0.0.1.example.com", "::"} {
		if err := removalsGuardURL(bad); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%q must be refused with a sentence that names 127.0.0.1, got %v", bad, err)
		}
	}
}

func TestRemovalsLeakCountFindsACredentialAndIgnoresAShortOne(t *testing.T) {
	if n := removalsLeaks("a line with nbt_abcdefgh.1234567890 in it", []string{"nbt_abcdefgh.1234567890", "", "abc"}); n != 1 {
		t.Errorf("one credential is in the text, counted %d", n)
	}
	if n := removalsLeaks("clean text", []string{"nbt_abcdefgh.1234567890"}); n != 0 {
		t.Errorf("none is in the text, counted %d", n)
	}
}

func TestRemovalsComposeImageNamesTheProductAndItsVersion(t *testing.T) {
	compose := "services:\n  netbox:\n    image: docker.io/netboxcommunity/netbox:v4.7.1@sha256:59e3   # tag v4.7.1\n  p:\n    image: docker.io/library/nginx:1.27@sha256:1\n"
	img, v := removalsComposeImage(compose, "netbox")
	if img != "docker.io/netboxcommunity/netbox:v4.7.1@sha256:59e3" || v != "4.7.1" {
		t.Errorf("netbox: %q %q", img, v)
	}
	nb := "    image: docker.io/networktocode/nautobot:2.4.43@sha256:7d61   # tag 2.4.43\n"
	if _, v := removalsComposeImage(nb, "nautobot"); v != "2.4.43" {
		t.Errorf("nautobot: %q", v)
	}
	if img, v := removalsComposeImage(compose, "nautobot"); img != "" || v != "" {
		t.Errorf("no nautobot image in the file: %q %q", img, v)
	}
}

func TestRemovalsNoteHasTheFormOfTheL107Notes(t *testing.T) {
	note := removalsNote("L109", "netbox-4", "netbox", "docker.io/x/netbox:v4.7.1@sha256:1", "4.7.1", "tests/lab/sot/compose/netbox-4.yml", "2026-12-28",
		[]removalsStep{{"a first check", "it works", "it | worked", true}, {"a second check", "it fails", "it did not", false}})
	for _, want := range []string{"# L109 — NetBox\n", "- **Date measured:** 2026-12-28\n", "- **Product and version:** NetBox **4.7.1**\n",
		"- **Image:** `docker.io/x/netbox:v4.7.1@sha256:1`\n", "- **Compose file:** `tests/lab/sot/compose/netbox-4.yml`\n",
		"- **Run:** `tests/lab/sot/run.sh netbox-4 removals`\n", "- **Capture pointer", "tests/lab/sot/removals/netbox-4/session.txt",
		"- **Status:** 1 of 2 checks passed", "## Claim\n", "## Observation\n", "| a first check | it works | it / worked | ok |", "| a second check | it fails | it did not | FAILED |",
		"### Not measured"} {
		if !strings.Contains(note, want) {
			t.Errorf("the note lacks %q:\n%s", want, note)
		}
	}
	if strings.Contains(note, "closed —") {
		t.Error("the harness never closes a row: the register's owner does")
	}
}

func TestRemovalsSessionWritesUnderTheRepositoryRoot(t *testing.T) {
	dir, note := removalsPaths("/repo", "netbox-4")
	if dir != "/repo/tests/lab/sot/removals/netbox-4" || note != "/repo/tests/lab/results/"+removalsRow+"-netbox-4.md" {
		t.Errorf("%q %q", dir, note)
	}
	top, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	dir, note = removalsPaths(top, "nautobot-3")
	if strings.Contains(dir, "tests/lab/tests/lab") || strings.Contains(note, "tests/lab/tests/lab") || !filepath.IsAbs(dir) || !filepath.IsAbs(note) {
		t.Errorf("the session would write in a folder of the test's own: %q %q", dir, note)
	}
	if _, err := os.Stat(filepath.Join(top, "tests", "lab", "results")); err != nil {
		t.Errorf("the notes folder is not under %s: %v", top, err)
	}
}

func TestRemovalsRowCountCountsTheRowOfADeviceAndNothingElse(t *testing.T) {
	text := "Waiting for approval: 3 devices\n  no address  leaf-003  arista_eos  has no address any more; lost an attribute\n  move        leaf-002  arista_eos  from lab2, was in lab\n" +
		"  change      leaf-004  key a → key b\n\nOnly one?      Add --device leaf-003.\nApproved: 1 device\n  moved     leaf-002\n  changed   leaf-002: address none → 10.88.0.2\n"
	for device, want := range map[string]int{"leaf-003": 1, "leaf-002": 1, "leaf-004": 1, "leaf-005": 0, "leaf-00": 0} {
		if got := removalsRowCount(text, device); got != want {
			t.Errorf("%s: %d rows, want %d", device, got, want)
		}
	}
	if got := removalsRowCount(text+"  remove      leaf-003  arista_eos  no longer in lab\n", "leaf-003"); got != 2 {
		t.Errorf("a device listed twice has two rows, counted %d", got)
	}
}

func TestRemovalsMapNamesTheTenantAsEachProductSpellsIt(t *testing.T) {
	if got := removalsMap("netbox")["tenant"]; got != "tenant.slug" {
		t.Errorf("netbox: %q", got)
	}
	if got := removalsMap("nautobot")["tenant"]; got != "tenant.name" {
		t.Errorf("nautobot: %q", got)
	}
}

func TestRemovalsPolicyReadsTheTenantTheMapGives(t *testing.T) {
	if !strings.Contains(removalsPolicy, "tenant: "+removalsTenant) {
		t.Error("the policy has no scope that reads the tenant, so losing it would be no loss")
	}
}

func TestRemovalsTenantPathsAreReadByTheirProfilesAndThePolicyLoadsWithThem(t *testing.T) {
	for _, product := range []string{"netbox", "nautobot"} {
		if path := removalsMap(product)["tenant"]; !sot.ValidPath(path) {
			t.Errorf("%s: no profile reads %q", product, path)
		}
	}
	inv := admission.Inventory{Devices: []admission.Device{{Name: "leaf-003", Platform: "arista_eos", Transport: admission.TransportTCP,
		Attributes: map[string]string{"site": "dc1", "tenant": removalsTenant}}}}
	if _, err := bundle.Parse([]byte(removalsPolicy), inv, policy.Env{}); err != nil {
		t.Errorf("the session's policy with a tenant: %v", err)
	}
}
