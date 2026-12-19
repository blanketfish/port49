//go:build lab

package lab

import (
	"strings"
	"testing"
)

// The note says which order each cell pastes, from the data.
func TestL98OrderFactSaysWhatCellBPastes(t *testing.T) {
	for _, sel := range []string{"iosxe", "iosxe1718", "eos"} {
		ref := "cisco_iosxe"
		if sel == "eos" {
			ref = "arista_eos"
		}
		lines := l98Rendered(t, ref)
		d, _ := l98OrderDFor(lines)
		v := &l98Env{sel: sel, xe: strings.HasPrefix(sel, "iosxe"), lines: lines, dLines: d}
		got := l98OrderFact(v)
		for _, want := range []string{"they are in the new order", "commit f5c8f341", "B1 then pastes the shipped file, in the new order"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q in %s", sel, want, got)
			}
		}
		if sel == "eos" && (strings.Contains(got, "the enable line last") || !strings.Contains(got, "the enable line second") || !strings.Contains(got, "EOS has no console block")) {
			t.Errorf("eos: the old order is described as IOS XE's: %s", got)
		}
		if sel != "eos" && !strings.Contains(got, "the enable line last") {
			t.Errorf("%s: the old order's enable line is not described: %s", sel, got)
		}
		if strings.Contains(got, "in its own order") {
			t.Errorf("%s: the old sentence is still there: %s", sel, got)
		}
		// A file not in order D keeps the old sentence.
		old, _ := l98OrderLegacyFor(lines)
		v.lines = old
		if got := l98OrderFact(v); !strings.Contains(got, "in its own order") {
			t.Errorf("%s: a file not in order D lost its sentence: %s", sel, got)
		}
	}
}

// Cell B on a fake router: with the router in the inventory, the order of commit f5c8f341 stops at a refused line, which is what B1
// starts from; the shipped file, now in order D, does not. So B pastes the old order and the lockout stays measured.
func TestL98FakeCellBStopsInTheOldOrderAndNotInTheShippedOne(t *testing.T) {
	for _, sel := range []string{"iosxe", "eos"} {
		for _, shipped := range []bool{false, true} {
			name := sel + "/old"
			if shipped {
				name = sel + "/shipped"
			}
			t.Run(name, func(t *testing.T) {
				v, _ := fakeStopEnv(t, sel)
				lines := v.legacy
				if shipped {
					lines = v.lines
				}
				v.pasteCell(l98PasteSpec{id: "B", in: true, running: true, lines: lines})
				o := v.cell("B")
				if o == nil || o.Missing != "" {
					t.Fatalf("B did not finish: %+v", o)
				}
				got := len(o.refused()) > 0
				if got == shipped {
					t.Errorf("refused lines: %v, with the %s order", got, name)
				}
			})
		}
	}
}

// A note says which Go test wrote it, not the register entry's name with "Test" in front.
func TestL98NotesNameTheTestThatWroteThem(t *testing.T) {
	rows, _, err := selectPlatforms("iosxe")
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	for _, tc := range []struct{ id, test, want string }{
		{"L98-stops", "L98StopPass", "by TestL98StopPass."},
		{"L98-backout", "L98BackOut", "by TestL98BackOut."},
		{"L98", "", "by TestL98."},
	} {
		n := &l88Note{id: tc.id, test: tc.test, p: rows[0], transport: "tcp"}
		out, err := n.render()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("%s: %.200s", tc.id, out)
		}
	}
}
