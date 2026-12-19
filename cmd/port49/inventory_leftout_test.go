package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/synccmd"
)

// The summary is printed by default, after a published sync and an unchanged one; the whole list
// only with --show-left-out.
func TestInventorySyncListsWhatWasLeftOutOnRequest(t *testing.T) {
	svc := startService(t)
	svc.writeSource(t, leaf01+"  - {name: leaf-02, addresses: [10.0.0.2]}\n"+
		"  - {name: leaf-03, addresses: [10.0.0.3]}\n  - {name: leaf-04, addresses: [10.0.0.4]}\n"+
		"  - {name: leaf-05, addresses: [10.0.0.5]}\n")
	args := []string{"inventory", "sync", "--service", svc.url, "--ca", svc.ca, "--cert", svc.cert, "--key", svc.key}
	for _, outcome := range []string{"published bundle 1", "unchanged: bundle 1"} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 0 || !strings.Contains(out.String(), outcome) ||
			strings.Count(out.String(), "4 devices are left out") != 1 || strings.Contains(out.String(), "leaf-05") {
			t.Fatalf("exit %d: %s %s", code, out.String(), errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run(append(args, "--show-left-out"), &out, &errOut); code != 0 ||
		strings.Count(out.String(), "  left out: source ") != 4 || !strings.Contains(out.String(), "device leaf-05 has no platform") {
		t.Fatalf("exit %d: %s %s", code, out.String(), errOut.String())
	}
}

// Every line is the service's text, so none reaches the terminal raw.
func TestPrintResultShowsTheDevicesPort49CannotServe(t *testing.T) {
	res := inventory.Result{Outcome: "published", Sequence: 2, LeftOut: []string{"source a: device x\x1b[2J has no platform"},
		WithoutAddress: []string{"source a: device pdu-001\nforged"}, LeftOutSummary: []string{"source a: 1 device\u2028 has"},
		LostDevices: []string{"leaf-07 lost its address\x1b, so port49 no longer serves it"}}
	var brief, full bytes.Buffer
	synccmd.PrintResult(&brief, res, false)
	synccmd.PrintResult(&full, res, true)
	if strings.Count(brief.String(), "\n") != 3 || strings.Count(full.String(), "\n") != 5 ||
		!strings.Contains(full.String(), "  no address: source a: device pdu-001") ||
		strings.ContainsAny(full.String(), "\x1b\u2028") {
		t.Fatalf("brief %q\nfull %q", brief.String(), full.String())
	}
}

// A sync refused over names that are there twice lists every record on request.
func TestPrintResultListsTheDuplicates(t *testing.T) {
	res := inventory.Result{Outcome: "refused", Reason: "source a: 1 device name is there more than once",
		Duplicates: []string{"sw-1: source a, ID 12, site dc1\x1b[2J", "sw-1: source a, ID 57, site dc2"}}
	var brief, full bytes.Buffer
	if synccmd.PrintResult(&brief, res, false) != 1 || synccmd.PrintResult(&full, res, true) != 1 {
		t.Error("a refused sync doesn't end with 1")
	}
	if strings.Count(brief.String(), "\n") != 1 || strings.Count(full.String(), "  more than once: sw-1: source a, ID ") != 2 ||
		strings.Contains(full.String(), "\x1b") {
		t.Fatalf("brief %q\nfull %q", brief.String(), full.String())
	}
}
