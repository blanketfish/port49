//go:build lab

package lab

import (
	"path/filepath"
	"strings"
	"testing"
)

// The four L96 images and the platform name each runs under. iosxe and iosxe1718 are both cisco_iosxe, and the
// capture file is named by platform, so a variant must carry its selector (L88's capName).
var l96PlatformNames = map[string]string{"eos": "arista_eos", "iosxe": "cisco_iosxe", "iosxe1718": "cisco_iosxe", "ceos436": "arista_ceos"}

func TestL96NamesDoNotCollideBetweenSelectors(t *testing.T) {
	notes, caps, evidence := map[string]string{}, map[string]string{}, map[string]string{}
	for sel, plat := range l96PlatformNames {
		note, ok := l96Notes[sel]
		if !ok {
			t.Fatalf("selector %q has no note name", sel)
		}
		// What capture() writes, and what the note must cite.
		capFile := l96CaptureName(sel) + "-" + plat + ".pcap"
		evFile := filepath.Join("tests/lab/evidence", capFile)
		for kind, m := range map[string]map[string]string{"note": notes, "capture": caps, "evidence": evidence} {
			name := map[string]string{"note": note, "capture": capFile, "evidence": evFile}[kind]
			if other, dup := m[name]; dup {
				t.Fatalf("%s %q is used by both %s and %s", kind, name, other, sel)
			}
			m[name] = sel
		}
		// The note cites its own file.
		n := newL88Note(platform{name: plat, version: "x"}, "tcp")
		n.capture(evFile)
		out, err := n.render()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "Capture: `"+evFile+"`") {
			t.Fatalf("%s: the note does not cite %s:\n%s", sel, evFile, out)
		}
	}
	// The default platforms keep the names already committed.
	if got := l96CaptureName("iosxe") + "-cisco_iosxe.pcap"; got != "L96-cisco_iosxe.pcap" {
		t.Fatalf("the 17.13 capture is %q, committed as L96-cisco_iosxe.pcap", got)
	}
	if got := l96CaptureName("eos") + "-arista_eos.pcap"; got != "L96-arista_eos.pcap" {
		t.Fatalf("the EOS capture is %q", got)
	}
	if !strings.HasPrefix(l96CaptureName("iosxe1718"), "L96-iosxe1718") {
		t.Fatalf("17.18's capture carries no variant: %q", l96CaptureName("iosxe1718"))
	}
}
