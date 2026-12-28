package shapetest

import (
	"errors"
	"os/exec"
	"testing"
)

func TestTheRemovedCellFindsADeviceInTheJSONOfACompactEncoder(t *testing.T) {
	out := `{"held_removals":[{"device":"leaf-011","source":"lab"},{"device":"leaf-012","source":"lab"}],"approved_removals":[{"device":"leaf-001"}]}`
	for _, c := range []struct {
		key, name string
		want      bool
	}{{"held_removals", "leaf-011", true}, {"held_removals", "leaf-012", true}, {"approved_removals", "leaf-011", false}, {"approved_removals", "leaf-001", true}, {"held_removals", "leaf-01", false}} {
		if got := has(out, c.key, c.name); got != c.want {
			t.Errorf("%s in %s: %v", c.name, c.key, got)
		}
	}
	spaced := `"held_removals": [ {"device": "leaf-011"}]`
	if !has(spaced, "held_removals", "leaf-011") {
		t.Error("the encoder with spaces")
	}
}

func TestADryRunThatWaitsMustExitWithExactlyOne(t *testing.T) {
	for code, want := range map[string]bool{"1": true, "2": false, "0": false} {
		err := exec.Command("sh", "-c", "exit "+code).Run()
		if code == "0" {
			if exitOne(err) {
				t.Error("a clean exit is not exit 1")
			}
			continue
		}
		if got := exitOne(err); got != want {
			t.Errorf("exit %s: %v", code, got)
		}
	}
	if exitOne(errors.New("connection refused")) || exitOne(nil) {
		t.Error("a refused connection is not the answer")
	}
}
