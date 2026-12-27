package sot

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/sot/sottest"
)

// defaultTagSource is a source whose filter.tags was not written, so it asks for port49.
func defaultTagSource(t *testing.T, stack string, n int) (*Source, *sottest.Server) {
	t.Helper()
	s := sottest.New(t, stack, n)
	m := Mapping{Filter: Filter{Status: []string{"active"}, Tags: []string{"port49"}}, Addresses: Addresses{Primary: true}}
	src, err := New(Config{Name: "dflt", Product: strings.SplitN(stack, "-", 2)[0], URL: s.URL, CAFile: s.CAFile, Token: NewSecret(token),
		API: "graphql", PageSize: 50, Mapping: m, TagIsDefault: true, Log: &bytes.Buffer{}})
	if err != nil {
		t.Fatal(err)
	}
	return src, s
}

// A source where no device has the default tag says so in plain words, with what to do, and gives no devices.
func TestNoDeviceWithTheDefaultTagIsSaid(t *testing.T) {
	for _, c := range []struct{ stack, product string }{{"netbox-4", "NetBox"}, {"nautobot-2", "Nautobot"}} {
		src, s := defaultTagSource(t, c.stack, 3)
		for i := 1; i <= 3; i++ {
			if s.Status == nil {
				s.Status = map[int]string{}
			}
			s.Status[i] = "planned" // the devices carry the tag, and none is active: the filter keeps none
		}
		inv, err := src.Fetch(context.Background())
		if err == nil || len(inv.Devices) != 0 {
			t.Fatalf("%s: %d devices, %v", c.stack, len(inv.Devices), err)
		}
		for _, p := range []string{`no active device has the tag "port49"`, "filter.tags", "port49-inventory.yaml", "put it on the devices", "[]"} {
			if !strings.Contains(err.Error(), p) {
				t.Errorf("%s: %q is not in: %v", c.stack, p, err)
			}
		}
	}
}

// A tag the product doesn't have at all (a 400 there) is said the same way for the default, not as a mistake in a line the
// config never had.
func TestADefaultTagTheProductLacksIsSaidWithoutBlamingAWrittenLine(t *testing.T) {
	src, s := defaultTagSource(t, "netbox-4", 3)
	src.cfg.Mapping.Filter.Tags = []string{"port49x"} // a tag no device has: the recorded server answers 400
	_ = s
	_, err := src.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), `has no tag "port49x"`) || !strings.Contains(err.Error(), "put it on the devices") ||
		strings.Contains(err.Error(), "correct the tag") {
		t.Fatalf("%v", err)
	}
}

// On a running install an empty read never empties the list: the second read fails, it doesn't answer with no devices.
func TestAnEmptyReadAfterADeviceListIsAFailureNotARemoval(t *testing.T) {
	src, s := defaultTagSource(t, "nautobot-2", 5)
	if inv, err := src.Fetch(context.Background()); err != nil || len(inv.Devices) != 5 {
		t.Fatalf("first read: %d, %v", len(inv.Devices), err)
	}
	s.Status = map[int]string{1: "planned", 2: "planned", 3: "planned", 4: "planned", 5: "planned"}
	if inv, err := src.Fetch(context.Background()); err == nil || len(inv.Devices) != 0 {
		t.Fatalf("second read: %d devices, %v", len(inv.Devices), err)
	}
}

// A source that wrote its own tags is not told it used the default: nothing changes for it.
func TestAWrittenEmptyTagListReadsEveryActiveDevice(t *testing.T) {
	s := sottest.New(t, "netbox-4", 3)
	m := Mapping{Filter: Filter{Status: []string{"active"}, Tags: []string{}}, Addresses: Addresses{Primary: true}}
	src, err := New(Config{Name: "all", Product: "netbox", URL: s.URL, CAFile: s.CAFile, Token: NewSecret(token), API: "graphql",
		PageSize: 50, Mapping: m, Log: &bytes.Buffer{}})
	if err != nil {
		t.Fatal(err)
	}
	if inv, err := src.Fetch(context.Background()); err != nil || len(inv.Devices) != 3 {
		t.Fatalf("%d, %v", len(inv.Devices), err)
	}
}
