package sot

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/sot/sottest"
)

// tagSource is a source filtered by the tag port49, written out or left to the default.
func tagSource(t *testing.T, stack string, n int, isDefault bool) (*Source, *sottest.Server, *bytes.Buffer) {
	t.Helper()
	s := sottest.New(t, stack, n)
	m := Mapping{Filter: Filter{Status: []string{"active"}, Tags: []string{"port49"}}, Addresses: Addresses{Primary: true}}
	log := &bytes.Buffer{}
	src, err := New(Config{Name: "dflt", Product: strings.SplitN(stack, "-", 2)[0], URL: s.URL, CAFile: s.CAFile, Token: NewSecret(token),
		API: "graphql", PageSize: 50, Mapping: asRecorded(strings.SplitN(stack, "-", 2)[0], m), TagIsDefault: isDefault, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return src, s, log
}

func allPlanned(s *sottest.Server, n int) {
	s.Status = map[int]string{}
	for i := 1; i <= n; i++ {
		s.Status[i] = "planned" // the devices carry the tag, and none is active: the filter keeps none
	}
}

// A default tag behaves as the same tag written out: a source with no tagged device is a normal answer, the first read and a read
// that follows one with devices alike, so the other sources go on and the removal limits protect a running list.
func TestADefaultTagReadsAsTheSameTagWrittenOut(t *testing.T) {
	for _, stack := range []string{"netbox-4", "nautobot-2"} {
		for _, isDefault := range []bool{false, true} {
			name := stack + map[bool]string{false: " written", true: " default"}[isDefault]
			src, s, _ := tagSource(t, stack, 4, isDefault)
			if inv, err := src.Fetch(context.Background()); err != nil || len(inv.Devices) != 4 {
				t.Fatalf("%s: first read %d, %v", name, len(inv.Devices), err)
			}
			allPlanned(s, 4)
			if inv, err := src.Fetch(context.Background()); err != nil || len(inv.Devices) != 0 {
				t.Errorf("%s: a read with no tagged device is %d devices, %v: want an empty list and no error", name, len(inv.Devices), err)
			}
		}
	}
}

// Only the default says in plain words that no device has the tag yet and what to do: the log says it once, and the source holds it
// for the dry run and for the syncer's own line.
func TestADefaultTagWithNoTaggedDeviceSaysSoInPlainWords(t *testing.T) {
	for _, c := range []struct{ stack, product string }{{"netbox-4", "NetBox"}, {"nautobot-2", "Nautobot"}} {
		src, s, log := tagSource(t, c.stack, 3, true)
		allPlanned(s, 3)
		for i := 0; i < 2; i++ {
			if _, err := src.Fetch(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		note := src.NoTaggedDevices()
		for _, p := range []string{`the tag "port49"`, "the default", "make it in " + c.product, "filter.tags", "port49-inventory.yaml", "[]"} {
			if !strings.Contains(note, p) {
				t.Errorf("%s: %q is not in: %s", c.stack, p, note)
			}
		}
		if n := strings.Count(log.String(), "read no device"); n != 1 {
			t.Errorf("%s: the log says it %d times, want once:\n%s", c.stack, n, log)
		}
		src.cfg.TagIsDefault = false
		if _, err := src.Fetch(context.Background()); err != nil || src.NoTaggedDevices() != "" {
			t.Errorf("%s: a written tag says it was the default: %q", c.stack, src.NoTaggedDevices())
		}
	}
}

// With a device tagged, the note is gone.
func TestTheNoTaggedDevicesNoteGoesWhenADeviceIsTagged(t *testing.T) {
	src, s, _ := tagSource(t, "netbox-4", 2, true)
	allPlanned(s, 2)
	src.Fetch(context.Background())
	if src.NoTaggedDevices() == "" {
		t.Fatal("no note for an empty read")
	}
	s.Status = nil
	if inv, err := src.Fetch(context.Background()); err != nil || len(inv.Devices) != 2 || src.NoTaggedDevices() != "" {
		t.Fatalf("%d devices, %v, note %q", len(inv.Devices), err, src.NoTaggedDevices())
	}
}

// A tag the product doesn't have stays an error, for the default as for a written tag; the default says that it is the default.
func TestATagTheProductLacksIsAnErrorForBoth(t *testing.T) {
	for _, isDefault := range []bool{false, true} {
		src, _, _ := tagSource(t, "netbox-4", 3, isDefault)
		src.cfg.Mapping.Filter.Tags = []string{"port49x"} // no device has it: the recorded server answers 400
		_, err := src.Fetch(context.Background())
		if err == nil || !strings.Contains(err.Error(), `"port49x"`) || !strings.Contains(err.Error(), "NetBox") {
			t.Fatalf("default %v: %v", isDefault, err)
		}
		if got := strings.Contains(err.Error(), "by default"); got != isDefault {
			t.Errorf("default %v: the error says 'by default': %v (%v)", isDefault, got, err)
		}
	}
}

// For virtual machines the advice names virtual_machines.filter.tags, and keeps what the tag may not be made for.
func TestTheDefaultTagErrorForVirtualMachinesNamesTheirSetting(t *testing.T) {
	e := &noSuchTag{product: "Nautobot", tag: "port49", key: "virtual_machines.filter.tags", elsewhere: "virtual machines", isDefault: true}
	for _, p := range []string{"virtual_machines.filter.tags", "doesn't allow it for virtual machines", "by default"} {
		if !strings.Contains(e.Error(), p) {
			t.Errorf("%q is not in: %s", p, e.Error())
		}
	}
}

// A virtual machines' filter left to its default says so, and one written does not, whatever the devices' filter is.
func TestAVirtualMachinesTagThatIsTheDefaultSaysSo(t *testing.T) {
	for _, vmDefault := range []bool{true, false} {
		f := readFields(t, "nautobot-2")
		f.only, f.noTag = tagged49(), true
		f.vms, f.restVMs, f.vmsDepth1 = drop(f.vms, "fw-01"), drop(f.restVMs, "fw-01"), drop(f.vmsDepth1, "fw-01")
		src, _ := f.source(t, "graphql", 50, vmMap("nautobot-2"))
		src.cfg.VMTagIsDefault, src.machines.cfg.VMTagIsDefault = vmDefault, vmDefault
		_, err := fetch(src)
		if err == nil || strings.Contains(err.Error(), "by default") != vmDefault {
			t.Errorf("the virtual machines' tag is the default %v: %v", vmDefault, err)
		}
	}
}

// TagDefaults is what the config said of each filter's tags.
func TestTagDefaultsSaysWhichFiltersTheConfigLeftToTheDefault(t *testing.T) {
	s := &Source{cfg: Config{TagIsDefault: true}}
	if d, m := s.TagDefaults(); !d || m {
		t.Errorf("devices only: %v %v", d, m)
	}
	s = &Source{cfg: Config{VMTagIsDefault: true}}
	if d, m := s.TagDefaults(); d || !m {
		t.Errorf("machines only: %v %v", d, m)
	}
}
