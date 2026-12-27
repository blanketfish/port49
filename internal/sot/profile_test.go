package sot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// statusOf is the body of /api/status/ as L30 recorded it for stack.
func statusOf(t *testing.T, stack string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "lab", "sot", "l30", stack, "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Body map[string]any `json:"body"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec.Body
}

// L27 and L30: the release is read from /api/status/, and every supported
// release they measured has its profile.
func TestEachMeasuredReleaseHasItsProfile(t *testing.T) {
	for stack, want := range map[string]string{"netbox-4": NetBox4, "nautobot-2": Nautobot2, "nautobot-3": Nautobot2} {
		product := strings.SplitN(stack, "-", 2)[0]
		v, err := versionOf(statusOf(t, stack), product)
		if err != nil {
			t.Fatalf("%s: %v", stack, err)
		}
		p, measured, err := Detect(v, "")
		if err != nil || p.Name != want || !measured || p.Product != product {
			t.Errorf("%s (%s): %s measured=%v %v", stack, v.Text, p.Name, measured, err)
		}
	}
}

func TestAnUnmeasuredMinorIsReadWithItsMajorsProfile(t *testing.T) {
	for _, c := range []struct {
		v    Version
		want string
	}{
		{Version{"netbox", "4.6.2", 4, 6}, NetBox4},
		{Version{"nautobot", "2.3.1", 2, 3}, Nautobot2},
		{Version{"nautobot", "3.0.0", 3, 0}, Nautobot2},
	} {
		p, measured, err := Detect(c.v, "")
		if err != nil || p.Name != c.want || measured {
			t.Errorf("%s: %s measured=%v %v", c.v.Text, p.Name, measured, err)
		}
	}
}

// Spec §10: an explicit override is available; without it, a newer major no
// lab run measured is refused.
func TestAnUnmeasuredMajorIsRefusedUnlessAProfileIsNamed(t *testing.T) {
	for v, want := range map[Version]string{
		{"netbox", "5.0.0", 5, 0}: "NetBox 5.0.0 is newer than the releases port49 has been tested with (NetBox 4.7). To read it " +
			"anyway, set profile: netbox_4 on this source in port49-inventory.yaml and restart port49-inventory. Until then " +
			"the last good inventory, if there is one, stays in use",
		{"nautobot", "4.0.0", 4, 0}: "Nautobot 4.0.0 is newer than the releases port49 has been tested with (Nautobot 2.4, " +
			"Nautobot 3.2). To read it anyway, set profile: nautobot_2 on this source in port49-inventory.yaml and restart " +
			"port49-inventory. Until then the last good inventory, if there is one, stays in use",
	} {
		if _, _, err := Detect(v, ""); err == nil || err.Error() != want {
			t.Errorf("%s: %v", v.Text, err)
		}
	}
	p, measured, err := Detect(Version{"netbox", "5.0.0", 5, 0}, NetBox4)
	if err != nil || p.Name != NetBox4 || measured {
		t.Fatalf("override: %s %v %v", p.Name, measured, err)
	}
	if _, _, err := Detect(Version{"netbox", "4.7.1", 4, 7}, Nautobot2); err == nil ||
		!strings.Contains(err.Error(), "is not a netbox profile") {
		t.Fatalf("a Nautobot profile for NetBox: %v", err)
	}
	// A measured release named with the profile detection picks stays measured.
	if _, measured, err := Detect(Version{"netbox", "4.7.1", 4, 7}, NetBox4); err != nil || !measured {
		t.Fatalf("4.7.1 as netbox_4: measured=%v %v", measured, err)
	}
}

// Decision 71: a release older than the ones port49 supports fails the sync
// in plain words, and no profile reads it.
func TestAnOlderReleaseIsRefusedInPlainWords(t *testing.T) {
	const supports = " is too old. port49 supports NetBox 4.x and Nautobot 2.x and 3.x. Upgrade "
	const until = ", or keep its devices in an inventory file (a source of type: file) until then"
	// The releases L27 and L30 recorded, by their own /api/status/.
	for stack, want := range map[string]string{
		"netbox-3.7":   "NetBox 3.7.8" + supports + "NetBox" + until,
		"nautobot-1.6": "Nautobot 1.6.32" + supports + "Nautobot" + until,
	} {
		product := strings.SplitN(stack, "-", 2)[0]
		v, err := versionOf(statusOf(t, stack), product)
		if err != nil {
			t.Fatalf("%s: %v", stack, err)
		}
		for _, profile := range append([]string{""}, ProfilesOf(product)...) {
			if _, _, err := Detect(v, profile); err == nil || err.Error() != want {
				t.Errorf("%s, profile %q: %v", stack, profile, err)
			}
		}
	}
	for _, v := range []Version{{"netbox", "3.6.9", 3, 6}, {"netbox", "2.11.12", 2, 11}, {"nautobot", "1.5.20", 1, 5},
		{"nautobot", "0.9.0", 0, 9}} {
		if _, _, err := Detect(v, ""); err == nil || !strings.Contains(err.Error(), v.Text+supports) {
			t.Errorf("%s: %v", v.Text, err)
		}
	}
}

func TestTheStatusMustNameTheProduct(t *testing.T) {
	if _, err := versionOf(statusOf(t, "nautobot-2"), "netbox"); err == nil ||
		!strings.Contains(err.Error(), "answers as Nautobot, and the source's type is netbox") {
		t.Fatalf("got %v", err)
	}
	if _, err := versionOf(map[string]any{}, "netbox"); err == nil || !strings.Contains(err.Error(), "netbox-version") {
		t.Fatalf("got %v", err)
	}
	// A version is the source's text: one that is not a version is refused
	// without being printed.
	if _, err := versionOf(map[string]any{"netbox-version": "4.7.1\x1b[2J"}, "netbox"); err == nil ||
		strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("got %v", err)
	}
	// A value of another shape is refused, and the error names the shape wanted.
	for _, raw := range []any{4.7, "12345.1.0", "4.7.1\n", "2.0.0b1"} {
		if _, err := versionOf(map[string]any{"netbox-version": raw}, "netbox"); err == nil ||
			!strings.Contains(err.Error(), "want <major>.<minor>") {
			t.Errorf("%#v: %v", raw, err)
		}
	}
	// A body naming both products is read as the configured one.
	both := map[string]any{"netbox-version": "4.7.1", "nautobot-version": "2.4.43"}
	if v, err := versionOf(both, "nautobot"); err != nil || v.Text != "2.4.43" || v.Major != 2 {
		t.Fatalf("both, as nautobot: %+v %v", v, err)
	}
}

// Decision 31: the map's vocabulary is what L27 and L30 recorded.
func TestTheVocabularyIsWhatWasRecorded(t *testing.T) {
	for path, ok := range map[string]bool{"site.slug": true, "role.slug": true, "platform.slug": true,
		"platform.network_driver": true, "location.name": true, "role.name": true, "platform.name": true,
		"status": true, "custom_fields.os_version": true, "custom_fields.Asset_Tag_2": true,
		"tenant.slug": true, "tenant.name": true, "site.region.top": true, "site.group.path": true, "site.region.slug": false,
		"site.region.depth": false, "location_type.Site": true, "location_type.Data Center": true,
		"location_type.": false, "location_type.a\nb": false, "site.name": false, "custom_fields.": false, "custom_fields.a-b": false, "name": false} {
		if ValidPath(path) != ok {
			t.Errorf("%s: %v", path, !ok)
		}
	}
	if p := profiles[NetBox4]; strings.Join(p.paths(), ",") != "location.slug,platform.slug,role.slug,site.group.path,site.group.top,site.region.path,site.region.top,site.slug,tenant.slug" {
		t.Fatalf("%v", p.paths())
	}
	if !KnownProfile("nautobot", Nautobot2) || KnownProfile("netbox", Nautobot2) || KnownProfile("netbox", "netbox_5") {
		t.Fatal("KnownProfile")
	}
	if strings.Join(ProfilesOf("netbox"), ",") != "netbox_4" || strings.Join(ProfilesOf("nautobot"), ",") != "nautobot_2" ||
		KnownProfile("netbox", "netbox_3_7") || KnownProfile("nautobot", "nautobot_1_6") {
		t.Fatalf("ProfilesOf: %v %v", ProfilesOf("netbox"), ProfilesOf("nautobot"))
	}
}

func TestTheRegionPathsAreReadOnNetBoxOnly(t *testing.T) {
	for _, path := range []string{"site.region.top", "site.region.path", "site.group.top", "site.group.path"} {
		if _, ok := profiles[NetBox4].fieldOf(path); !ok {
			t.Errorf("netbox_4 doesn't read %s", path)
		}
		if _, ok := profiles[Nautobot2].fieldOf(path); ok {
			t.Errorf("nautobot_2 reads %s", path)
		}
		if !ValidPath(path) {
			t.Errorf("%s is not a valid path", path)
		}
	}
	if f, _ := profiles[NetBox4].virtualMachines().fieldOf("site.region.top"); f.rest == nil || f.graphql == nil {
		t.Errorf("virtual machines don't read a region over both APIs: %v", f)
	}
}

func TestARegionsOwnSlugIsRefusedWithTheTwoThatWork(t *testing.T) {
	m := Mapping{Map: map[string]string{"platform": "platform.slug", "region": "site.region.slug"}}
	err := m.check(profiles[NetBox4], "graphql")
	if err == nil || !strings.Contains(err.Error(), "site.region.top") || !strings.Contains(err.Error(), "site.region.path") ||
		!strings.Contains(err.Error(), "emea/netherlands/amsterdam") {
		t.Fatalf("%v", err)
	}
	if ValidPath("site.group.slug") {
		t.Error("a site group's slug is a valid path")
	}
	if RefusedPath("site.group.slug") == "" || RefusedPath("site.slug") != "" || RefusedPath("site.region.top") != "" {
		t.Error("RefusedPath refuses the wrong paths")
	}
}

func TestARegionPathOnNautobotSaysThereIsNone(t *testing.T) {
	m := Mapping{Map: map[string]string{"platform": "platform.name", "region": "site.region.top"}}
	err := m.check(profiles[Nautobot2], "graphql")
	if err == nil || !strings.Contains(err.Error(), "Nautobot has no regions or site groups") ||
		!strings.Contains(err.Error(), "location_type.<type>") {
		t.Fatalf("%v", err)
	}
}
