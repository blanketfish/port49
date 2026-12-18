package lab

import (
	"slices"
	"strings"
	"testing"
)

// headsOf is the first line of each block, cut to the words that name the command, so the lists below hold no address or key.
func headsOf(lines []string) []string {
	var out []string
	for _, b := range l98Blocks(lines) {
		out = append(out, strings.TrimSpace(b[0]))
	}
	return out
}

func hasPrefixes(t *testing.T, name string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d blocks, want %d:\n%q", name, len(got), len(want), got)
		return
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("%s: block %d is %q, want it to start %q", name, i+1, got[i], want[i])
		}
	}
}

// The files' command lines, in order, written out: the order the stop pass and cells D and F measured over plain TCP (the TLS
// files were not measured). Sorting the file by order D's table cannot see a move inside a group (the default exec list ahead
// of the login list, the console's `aaa authorization console` ahead of its block, a line dropped), so this list is compared
// exactly. If it fails, the shipped order is not the measured one: run TestL98StopPass again before changing this list.
var l98ShippedHeads = map[string][]string{
	"cisco_iosxe": {"aaa new-model", "tacacs server port49-1", "tacacs server port49-2", "aaa group server tacacs+ port49",
		"aaa authentication login CONSOLE local", "aaa authorization exec CONSOLE local", "aaa authorization commands 1 CONSOLE local",
		"aaa authorization commands 7 CONSOLE local", "aaa authorization commands 15 CONSOLE local", "line con 0", "aaa authorization console",
		"aaa authentication login default group port49 local", "aaa authorization exec default group port49 local",
		"aaa authentication enable default group port49", "aaa accounting exec default start-stop group port49",
		"aaa accounting commands 1 default start-stop group port49", "aaa accounting commands 7 default start-stop group port49",
		"aaa accounting commands 15 default start-stop group port49", "aaa authorization commands 1 default group port49 local",
		"aaa authorization commands 7 default group port49 local", "privilege exec level 7 clear counters", "aaa authorization config-commands",
		"aaa authorization commands 15 default group port49 local"},
	"arista_eos": {"ip tacacs ", "tacacs-server host ", "tacacs-server host ", "aaa group server tacacs+ port49",
		"aaa authentication login default group port49 local", "aaa authorization exec default group port49 local",
		"aaa authentication enable default group port49", "aaa accounting exec default start-stop group port49",
		"aaa accounting commands all default start-stop group port49", "aaa authorization commands all default group port49 local"},
}

func TestL98ShippedFilesAreTheMeasuredOrderExactly(t *testing.T) {
	for ref, want := range l98ShippedHeads {
		lines := l98Rendered(t, ref)
		hasPrefixes(t, ref, headsOf(lines), want)
		d, err := l98OrderDFor(lines)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(d, lines) {
			t.Errorf("%s: the file is not in order D: the cells D, F and the stop pass paste another order than a person pasting the file", ref)
		}
		withComments := l98WithComments(t, ref)
		out, err := l98OrderDWithComments(withComments)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(out, withComments) {
			t.Errorf("%s: the file with its comments is not in order D: cell F pastes another order than the file", ref)
		}
	}
}

// What cell B pastes: the order the reference files had in commit f5c8f341 (read from that commit, top-level lines of
// deploy/device-aaa/cisco_iosxe.cfg and arista_eos.cfg), which is the order cells C, B and A were first measured in. The lines that
// turn command authorization on come before accounting and the console block, so a paste with the router in the inventory
// stops partway.
func TestL98LegacyOrderIsTheOneInF5C8F341(t *testing.T) {
	want := map[string][]string{
		"cisco_iosxe": {"aaa new-model", "tacacs server port49-1", "tacacs server port49-2", "aaa group server tacacs+ port49",
			"aaa authentication login default ", "aaa authorization exec default ", "aaa authorization commands 1 default ",
			"aaa authorization commands 7 default ", "aaa authorization commands 15 default ", "aaa authorization config-commands",
			"privilege exec level 7 clear counters", "aaa accounting exec default ", "aaa accounting commands 1 default ",
			"aaa accounting commands 7 default ", "aaa accounting commands 15 default ", "aaa authentication login CONSOLE ",
			"aaa authorization exec CONSOLE ", "aaa authorization commands 1 CONSOLE ", "aaa authorization commands 7 CONSOLE ",
			"aaa authorization commands 15 CONSOLE ", "line con 0", "aaa authorization console", "aaa authentication enable default "},
		"arista_eos": {"ip tacacs ", "tacacs-server host ", "tacacs-server host ", "aaa group server tacacs+ port49",
			"aaa authentication login default ", "aaa authentication enable default ", "aaa authorization exec default ",
			"aaa authorization commands all default ", "aaa accounting exec default ", "aaa accounting commands all default "},
	}
	for ref, w := range want {
		old, err := l98OrderLegacyFor(l98Rendered(t, ref))
		if err != nil {
			t.Fatal(err)
		}
		hasPrefixes(t, ref, headsOf(old), w)
		if len(old) != len(l98Rendered(t, ref)) {
			t.Errorf("%s: the old order has %d lines, the file %d", ref, len(old), len(l98Rendered(t, ref)))
		}
	}
	if _, err := l98OrderLegacyFor([]string{"aaa new-model", "something else"}); err == nil {
		t.Error("a line the old order does not know was placed silently")
	}
}
