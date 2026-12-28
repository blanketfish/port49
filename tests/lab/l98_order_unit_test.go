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

// echoedPaste is what a device prints for a paste in one write: every line echoed at the config prompt, wrapped at width columns
// when it is longer (width 0: not wrapped). At the line numbered refuseAt (counted over the lines that are not comments or
// blanks, from 1; 0 for none) the device adds a refusal after the echo.
func echoedPaste(raw []string, node string, width, refuseAt int) string {
	var b strings.Builder
	n := 0
	for _, ln := range raw {
		echo := node + "(config)#" + ln
		for width > 0 && len(echo) > width {
			b.WriteString(echo[:width] + "\r\n")
			echo = echo[width:]
		}
		b.WriteString(echo + "\r\n")
		if t := strings.TrimSpace(ln); t != "" && !strings.HasPrefix(t, "!") && !strings.HasPrefix(t, "#") {
			n++
			if n == refuseAt {
				b.WriteString("% Invalid input detected at '^' marker.\r\n")
			}
		}
	}
	return b.String() + node + "(config)#"
}

// l98QuotingComment is a comment that quotes a refusal, as an operator's own notes in a pasted file may.
const l98QuotingComment = "! A refused line answers: % Invalid input detected at '^' marker."

// What the old reading did: it classified the whole echoed transcript, and a comment can quote a refusal.
func TestL98ClassifyingTheWholeEchoedTranscriptWouldHaveRefusedACleanPaste(t *testing.T) {
	raw := append([]string{l98QuotingComment}, l98WithComments(t, "cisco_iosxe")...)
	if l98Classify(echoedPaste(raw, "xe1", 0, 0)) != "refused" {
		t.Error("the comment quotes no refusal in words the classifier knows, so the test below checks nothing")
	}
}

// F pastes the files' comments and one that quotes a refused line, the device echoes them,
// and a clean paste must still read as accepted, wrapped or not; one real refusal must still be found and name its command.
func TestL98PasteOfTheRealFilesWithTheirCommentsIsNotRefused(t *testing.T) {
	for _, tc := range []struct{ ref, node string }{{"cisco_iosxe", "xe1"}, {"arista_eos", "leaf1"}} {
		raw := append([]string{l98QuotingComment}, l98WithComments(t, tc.ref)...)
		var cmds []string
		for _, ln := range raw {
			if t := strings.TrimSpace(ln); t != "" && !strings.HasPrefix(t, "!") && !strings.HasPrefix(t, "#") {
				cmds = append(cmds, ln)
			}
		}
		for _, width := range []int{0, 80, 60, 64, 70, 75, 90, 100, 120, 132} {
			if v, got := l98PasteVerdict(echoedPaste(raw, tc.node, width, 0), tc.node); v != "accepted" || len(got) != 0 {
				t.Errorf("%s width %d: a clean paste read as %s: %+v", tc.ref, width, v, got)
			}
			v, got := l98PasteVerdict(echoedPaste(raw, tc.node, width, 5), tc.node)
			if v != "refused" || len(got) != 1 || strings.TrimSpace(got[0].Cmd) != strings.TrimSpace(cmds[4]) || !strings.HasPrefix(got[0].Words, "% Invalid input") {
				t.Errorf("%s width %d: one refusal at the fifth command, got %+v (want the command %q)", tc.ref, width, got, strings.TrimSpace(cmds[4]))
			}
		}
	}
}

// port49's own refusal, a line of its own on IOS XE, names the command it refused.
func TestL98RefusedInPasteCountsPort49sOwnLine(t *testing.T) {
	tr := "xe1(config)#aaa authorization config-commands\r\n" +
		"xe1(config)#privilege exec level 7 clear counters\r\n" +
		"port49: this session was not authenticated by port49\r\n" +
		"xe1(config)#aaa accounting exec default start-stop group port49\r\n" +
		"xe1(config)#"
	v, got := l98PasteVerdict(tr, "xe1")
	if v != "refused" || len(got) != 1 || got[0].Cmd != "privilege exec level 7 clear counters" || !strings.HasPrefix(got[0].Words, "port49: ") {
		t.Errorf("%s %+v", v, got)
	}
}
