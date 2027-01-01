package platform

import (
	"strings"
	"testing"
)

// v0.1.0 loaded any `after` word in a site's own redact list, a `*` or `a*`
// included, and such a word hid nothing. An update never stops a start, so
// they still load, and still hide nothing.
func TestASitesOddStarStillLoadsAndHidesNothing(t *testing.T) {
	for _, after := range []string{"*", "a*", "*e", "**", "*a*"} {
		d, _ := DialectFor("arista_eos")
		d.Redact = []Redaction{{Match: []string{"**"}, After: after}}
		if err := Validate("arista_eos", d); err != nil {
			t.Errorf("after %q no longer loads: %v", after, err)
		}
		line := strings.Fields("username bob privilege 15 nothing here")
		if _, hidden := Redact(d.Redact, line); hidden {
			t.Errorf("after %q hides words", after)
		}
		if got := RuleSite(d.Redact); len(got) != 1 || got[0].After != after {
			t.Errorf("after %q: the rule list reads it as %+v", after, got)
		}
		if !d.Redact[0].NoEffect() {
			t.Errorf("after %q: not said to hide nothing", after)
		}
	}
	if (Redaction{Match: []string{"**"}, After: "*-group"}).NoEffect() || (Redaction{Match: []string{"**"}, After: "key"}).NoEffect() {
		t.Error("a word that works is said to hide nothing")
	}
}

// A site's own ending word hides in the log, and decides nothing about what a
// device is sent, because in v0.1.0 it decided nothing.
func TestASitesEndingWordHidesInTheLogAndDecidesNothing(t *testing.T) {
	site := []Redaction{{Match: []string{"**"}, After: "*-group"}}
	words := strings.Fields("set snmp trap-group g1 targets 10.0.0.1")
	if _, hidden := Redact(site, words); !hidden {
		t.Error("the log does not hide it")
	}
	if _, hidden := Redact(RuleSite(site), words); hidden {
		t.Error("it decides what a device is sent")
	}
	// A site's plain word decides, as it always did.
	plain := []Redaction{{Match: []string{"**"}, After: "trap-group"}}
	if _, hidden := Redact(RuleSite(plain), words); !hidden {
		t.Error("a plain site word no longer decides")
	}
}
