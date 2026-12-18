package platform

import "testing"

func TestNearest(t *testing.T) {
	for name, want := range map[string]string{
		"arista":        "arista_eos",
		"eos":           "arista_eos",
		"Arista-EOS":    "arista_eos",
		"aristaeos":     "arista_eos",
		"arista_eoss":   "arista_eos",
		"arista_eso":    "arista_eos",
		"junos":         "juniper_junos",
		"juniper":       "juniper_junos",
		"juniper_juno":  "juniper_junos",
		"ios_xe":        "cisco_iosxe",
		"cisco_ios_xe":  "cisco_iosxe",
		"nxos":          "cisco_nxos",
		"cisco":         "", // two
		"cisco_iosxr":   "", // another system, one letter away from cisco_iosxe
		"iosxr":         "",
		"cisco_ios":     "",
		"nokia_srlinux": "",
		"os":            "",
		"":              "",
		"_":             "",
	} {
		if got := Nearest(name, Names()); got != want {
			t.Errorf("Nearest(%q) = %q, want %q", name, got, want)
		}
	}
	if got := Nearest("iosxr", append(Names(), "cisco_iosxr")); got != "cisco_iosxr" {
		t.Errorf("a platform the policy defines: %q", got)
	}
}
