package inventory

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/blanketfish/port49/internal/admission"

	"github.com/blanketfish/port49/internal/sot/sottest"
	"strings"
	"testing"
)

// untagged is a source that read no device and says, as a sot.Source on the default tag does, why.
type untagged struct {
	*memSource
	note string
}

func (u untagged) NoTaggedDevices() string { return u.note }

// DryCopy is what sot.Source gives a dry run: a copy that says the same words to the log it is given, as "source nb: text".
func (u untagged) DryCopy(log io.Writer) Source { return untaggedLogging{u, log} }

type untaggedLogging struct {
	untagged
	log io.Writer
}

func (u untaggedLogging) Fetch(ctx context.Context) (admission.Inventory, error) {
	fmt.Fprintln(u.log, "port49-inventory: "+strings.Replace(u.note, "source nb ", "source nb: ", 1))
	return u.untagged.Fetch(ctx)
}

const noTagNote = `source nb read no device: a device needs the tag "port49" (the default for filter.tags). If no device has the tag yet, make it in NetBox`

// A source with no tagged device is a normal answer: the sources beside it go on, and a device that was in it can leave.
func TestASourceWithNoTaggedDeviceDoesNotBlockTheOthers(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(3))
	nb := untagged{&memSource{name: "nb"}, noTagNote}
	rig.s.Sources = append(rig.s.Sources, nb)
	rig.s.MaxRemovedPercent = 100
	if res := rig.sync(t); res.Outcome != OutcomePublished || res.Sequence != 1 {
		t.Fatalf("a first install with the file and an untagged NetBox: %+v\n%s", res, rig.out)
	}
	nb.inv.Devices = devices(6).Devices[3:]
	if res := rig.sync(t); res.Outcome != OutcomePublished || res.Sequence != 2 {
		t.Fatalf("NetBox gets its first tagged devices: %+v\n%s", res, rig.out)
	}
	nb.inv.Devices = nil // the last tagged device leaves: a source that suddenly has none is not read, and nothing of it is removed
	rig.s.MaxRemovedPercent = 100
	if res := rig.sync(t); res.Outcome != OutcomeUnchanged || len(res.Unread) != 1 || res.Unread[0].Source != "nb" ||
		!strings.Contains(res.Unread[0].Message, "answered with no device") || len(rig.s.Current().Inv.Devices) != 6 {
		t.Fatalf("the last tagged device leaves, whatever the limit: %+v\n%s", res, rig.out)
	}
}

// When no source has a device, the refusal says why in the same words, and so does a dry run.
func TestAnEmptyInventoryNamesTheUntaggedSource(t *testing.T) {
	rig := newSyncRig(t, syncPolicy, devices(0))
	rig.src.inv.Devices = nil
	nb := untagged{&memSource{name: "nb"}, noTagNote}
	rig.s.Sources = []Source{nb}
	rig.s.MaxRemovedPercent = 10
	res := rig.sync(t)
	if res.Outcome != OutcomeRefused || !strings.Contains(res.Reason, "the sources name no device") || !strings.Contains(res.Reason, noTagNote) {
		t.Fatalf("the refusal: %+v", res)
	}
	dry := rig.s.Preview(t.Context())
	if !strings.Contains(dry.Reason, noTagNote) {
		t.Errorf("a dry run's reason does not say it: %q", dry.Reason)
	}
	if strings.Contains(strings.Join(dry.Filters, "\n"), noTagNote) {
		t.Errorf("a dry run says it twice: %q", dry.Filters)
	}
	if len(dry.SourceNotes) != 0 {
		t.Errorf("a dry run says it again as a note: %q", dry.SourceNotes)
	}
}

// From the config to the words: a source whose filter.tags is left out says that no device has the default tag, and one that wrote
// the same tag does not. Nothing between Load and the source may drop that the tag is the default.
func TestAConfigWithNoTagsGivesASourceThatSaysItsDefault(t *testing.T) {
	t.Setenv("PORT49_TEST_NETBOX_TOKEN", testToken)
	for _, c := range []struct {
		filter string
		says   bool
	}{{"", true}, {"    filter: {status: [active]}\n", true}, {"    filter: {tags: [port49]}\n", false}} {
		srv := sottest.New(t, "netbox-4", 3)
		srv.Status = map[int]string{1: "planned", 2: "planned", 3: "planned"}
		body := minimalConfig + "  - name: nb\n    type: netbox\n    url: " + srv.URL + "\n    ca_file: " + srv.CAFile +
			"\n    token_secret_ref: env:PORT49_TEST_NETBOX_TOKEN\n    api: graphql\n" + c.filter
		cfg, err := loadString(t, body)
		if err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		srcs, err := NewSources(cfg.Sync, &log)
		if err != nil {
			t.Fatal(err)
		}
		src := srcs[len(srcs)-1]
		if _, err := src.Fetch(t.Context()); err != nil {
			t.Fatal(err)
		}
		note := noTaggedLines([]Source{src})
		if got := len(note) == 1 && strings.Contains(note[0], `the tag "port49"`); got != c.says {
			t.Errorf("filter %q: says the default %v (%q), want %v", c.filter, got, note, c.says)
		}
	}
}

// The config's word on each tag reaches the source: the devices' and the virtual machines' are told apart, and a tag that is
// written is not the default.
func TestEachFiltersTagDefaultReachesTheSource(t *testing.T) {
	t.Setenv("PORT49_TEST_NETBOX_TOKEN", testToken)
	for _, c := range []struct {
		extra             string
		devices, machines bool
	}{
		{"", true, false},
		{"    virtual_machines: {}\n", true, true},
		{"    virtual_machines: {filter: {tags: [other]}}\n", true, false},
		{"    filter: {tags: [port49]}\n    virtual_machines: {}\n", false, true},
		{"    filter: {tags: [port49]}\n    virtual_machines: {filter: {tags: [port49]}}\n", false, false},
	} {
		srv := sottest.New(t, "netbox-4", 1)
		body := minimalConfig + "  - name: nb\n    type: netbox\n    url: " + srv.URL + "\n    ca_file: " + srv.CAFile +
			"\n    token_secret_ref: env:PORT49_TEST_NETBOX_TOKEN\n    api: graphql\n" + c.extra
		cfg, err := loadString(t, body)
		if err != nil {
			t.Fatalf("%q: %v", c.extra, err)
		}
		srcs, err := NewSources(cfg.Sync, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		d, m := srcs[len(srcs)-1].(interface{ TagDefaults() (bool, bool) }).TagDefaults()
		if d != c.devices || m != c.machines {
			t.Errorf("%q: the source has devices %v, machines %v; want %v, %v", c.extra, d, m, c.devices, c.machines)
		}
	}
}
