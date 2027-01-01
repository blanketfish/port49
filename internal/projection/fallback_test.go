package projection

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

// Where a projection is given no patterns it judges by the list v0.1.0 shipped:
// a word the log table gained since hides nothing from it.
func TestTheFallbackPatternsAreTheVersionZeroOneZeroList(t *testing.T) {
	words := strings.Fields("set snmp trap-group g1 targets 10.0.0.1")
	if _, hidden := platform.Redact(fallbackRedactions("juniper_junos"), words); hidden {
		t.Error("the fallback hides a log-only word")
	}
	if _, hidden := platform.Redact(platform.Redactions("juniper_junos"), words); !hidden {
		t.Error("the log does not hide it, so this test proves nothing")
	}
}
