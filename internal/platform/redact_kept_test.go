package platform

import (
	"slices"
	"strings"
	"testing"
)

// hiddenIn is whether redaction with rules changes line, read as one `cmd`
// (Junos's form), as a vector of words, as a rule, and as a record of both.
func hiddenIn(rules []Redaction, line string) (cmd, vector, rule, record bool) {
	_, cmd = Redact(rules, []string{line})
	words := strings.Fields(line)
	_, vector = Redact(rules, words)
	_, rule = RedactRule(rules, words)
	_, _, record = RedactRecord(rules, []string{"service=shell", "cmd=" + line}, words)
	return cmd, vector, rule, record
}

// Decision 72: on Junos three commands are shown in full, with the `<cr>`
// Junos ends a record with or without it.
func TestThreeJunosCommandsAreKeptWhole(t *testing.T) {
	junos := Redactions("juniper_junos")
	for _, line := range []string{
		"set cli screen-length 0",
		"set cli screen-length 24",
		"set cli screen-length 99999",
		"set cli screen-width 0",
		"set cli screen-width 132",
		"show cli authorization",
		"set cli screen-length 0 <cr>",
		"set cli screen-width 0 <cr>",
		"show cli authorization <cr>",
	} {
		if cmd, vector, rule, record := hiddenIn(junos, line); cmd || vector || rule || record {
			t.Errorf("%q: hidden as cmd=%v vector=%v rule=%v record=%v", line, cmd, vector, rule, record)
		}
		if HidingKeyword("juniper_junos", strings.Fields(line)) != "" {
			t.Errorf("%q: a keyword is named for a command that hides nothing", line)
		}
	}
	// The record keeps both forms as sent, the raw pair with its <cr>.
	raw := []string{"service=shell", "cmd=set cli screen-length 0 <cr>"}
	vector := []string{"set", "cli", "screen-length", "0"}
	if r, v, redacted := RedactRecord(junos, raw, vector); redacted || !slices.Equal(r, raw) || !slices.Equal(v, vector) {
		t.Fatalf("%v %v %v", r, v, redacted)
	}
}

// Decision 72, ruling 2: everything near the three commands hides as before.
// MARKER stands for a secret, and no form of a line may print it.
func TestEverythingElseAfterCliStaysHidden(t *testing.T) {
	junos := Redactions("juniper_junos")
	for _, line := range []string{
		// The issue's cases.
		"set cli MARKER",
		"set cli prompt MARKER",
		"set cli screen-length MARKER",
		// Another value where the number goes.
		"set cli screen-width MARKER",
		"set cli screen-length 123456",
		"set cli screen-length 0x10",
		"set cli screen-length -1",
		"set cli screen-length +1",
		"set cli screen-length 1.5",
		"set cli screen-length 1e3",
		"set cli screen-length ٣",
		"set cli screen-length",
		"set cli screen-width",
		// More words after it.
		"set cli screen-length 0 MARKER",
		"set cli screen-width 0 MARKER",
		"set cli screen-length 0 0",
		"set cli screen-length 0 <cr> MARKER",
		"set cli screen-length 0 <cr> <cr>",
		"show cli authorization MARKER",
		"show cli authorization | match MARKER",
		"show cli authorization <cr> MARKER",
		// Other words after cli.
		"show cli MARKER",
		"show cli history",
		"show cli directory",
		"set cli timestamp format MARKER",
		"set cli directory MARKER",
		"set cli idle-timeout 5",
		"set cli screen-lengthX 0",
		"set cli screen-length0",
		"set cli screen-length=0",
		"set cli authorization",
		"show cli screen-length 0",
		// A short form of a word, of the command or of the keyword.
		"set cl screen-length 0",
		"set c screen-length 0",
		"se cli screen-length 0",
		"set cli screen-l 0",
		"set cli screen-w 0",
		"sh cli authorization",
		"show cli auth",
		"show cl authorization",
		"set clie MARKER",
		"set client-secret MARKER",
		// Capitals.
		"SET CLI SCREEN-LENGTH 0",
		"set CLI screen-length 0",
		"Set cli screen-length 0",
		"set cli Screen-Length 0",
		"show cli Authorization",
		// Other spacing.
		"set  cli screen-length 0",
		"set cli  screen-length 0",
		"set cli screen-length  0",
		" set cli screen-length 0",
		"set cli screen-length 0 ",
		"set\tcli screen-length 0",
		"set cli screen-length\t0",
		"set cli screen-length 0\n",
		"set\u00a0cli screen-length 0",
		"show cli authorization ",
		// Something before it, or another command with these words in it.
		"do set cli screen-length 0",
		"run set cli screen-length 0",
		"edit ; set cli screen-length 0",
		"set cli screen-length 0 ; set cli MARKER",
		"set system services cli MARKER",
		"set access profile p client c cli MARKER",
	} {
		cmd, vector, rule, record := hiddenIn(junos, line)
		// A line that differs from a kept one in its spacing alone has the
		// kept one's words: only the form that carries the spacing hides.
		spacing := line != strings.Join(strings.Fields(line), " ")
		if !cmd || !record || !spacing && (!vector || !rule) {
			t.Errorf("%q: shown as cmd=%v vector=%v rule=%v record=%v", line, !cmd, !vector, !rule, !record)
		}
		out, _ := Redact(junos, []string{line})
		r, v, _ := RedactRecord(junos, []string{"cmd=" + line}, strings.Fields(line))
		if all := strings.Join(slices.Concat(out, r, v), " "); strings.Contains(all, "MARKER") {
			t.Errorf("%q: MARKER is printed: %s", line, all)
		}
	}
}

// Decision 72, rulings 3 and 4: no other platform's records keep the
// commands, a policy's own pattern still reads them, and a whole keyword
// still hides.
func TestTheKeptCommandsAreTheBuiltInJunosTablesAlone(t *testing.T) {
	kept := []string{"set cli screen-length 0", "set cli screen-width 0", "show cli authorization", "set cli screen-length 0 <cr>"}
	for _, name := range []string{"default", "", "arista_eos", "cisco_iosxe", "cisco_nxos", "cisco_iosxr", "generic", "juniper_junos2"} {
		for _, line := range kept {
			if cmd, vector, rule, record := hiddenIn(Redactions(name), line); !cmd || !vector || !rule || !record {
				t.Errorf("%s: %q is shown", name, line)
			}
			if HidingKeyword(name, strings.Fields(line)) != "client-secret" {
				t.Errorf("%s: %q: the keyword is %q", name, line, HidingKeyword(name, strings.Fields(line)))
			}
		}
	}
	// Text for no one platform may quote a Junos rule, so it reads the three
	// commands as Junos does, and everything near them as before.
	for _, line := range kept {
		if cmd, vector, rule, record := hiddenIn(AllRedactions(), line); cmd || vector || rule || record {
			t.Errorf("AllRedactions: %q is hidden", line)
		}
	}
	if got := RedactQuoted(AllRedactions(), `a rule "set cli screen-length 0"`); got != `a rule "set cli screen-length 0"` {
		t.Errorf("RedactQuoted: %s", got)
	}
	for _, line := range []string{"set cli MARKER", "set cli prompt MARKER", "set cli screen-length MARKER", "set cli screen-length 0 MARKER"} {
		if got := RedactQuoted(AllRedactions(), `a rule "`+line+`"`); strings.Contains(got, "MARKER") {
			t.Errorf("RedactQuoted: %s", got)
		}
		if len(HiddenValues(AllRedactions(), strings.Fields(line))) == 0 {
			t.Errorf("HiddenValues: %q gives none", line)
		}
	}
	if v := HiddenValues(AllRedactions(), strings.Fields("set cli screen-length 0")); len(v) != 0 {
		t.Errorf("HiddenValues: %q", v)
	}
	// On Junos a quoted rule prints as its command does.
	if got := RedactQuoted(Redactions("juniper_junos"), `a rule "set cli screen-length 0"`); got != `a rule "set cli screen-length 0"` {
		t.Errorf("RedactQuoted on Junos: %s", got)
	}
	if got := RedactQuoted(Redactions("juniper_junos"), `a rule "set cli prompt MARKER"`); strings.Contains(got, "MARKER") {
		t.Errorf("RedactQuoted on Junos: %s", got)
	}
	// A policy's pattern, added to the built-in ones as a block adds it.
	two := 2
	for _, extra := range []Redaction{
		{Match: []string{"**"}, After: "client-id"},
		{Match: []string{"**"}, After: "cli"},
		{Match: []string{"**"}, After: "screen-length"},
		{Match: []string{"set", "cli", "**"}, From: &two},
		{Match: []string{"**"}, After: "set"},
	} {
		rules := append(Redactions("juniper_junos"), extra)
		if cmd, vector, rule, record := hiddenIn(rules, "set cli screen-length 0"); !cmd || !vector || !rule || !record {
			t.Errorf("a policy's pattern after %q from %v does not hide the command", extra.After, extra.From)
		}
	}
	// A list a caller built by hand has no exception either.
	byHand := []Redaction{{Match: []string{"**"}, After: "client-secret"}}
	if cmd, _, _, _ := hiddenIn(byHand, "set cli screen-length 0"); !cmd {
		t.Error("a pattern outside the built-in Junos table keeps the command")
	}
}
