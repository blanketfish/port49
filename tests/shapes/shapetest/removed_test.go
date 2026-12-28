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
	spaced := "{\n  \"held_removals\": [\n    {\"device\": \"leaf-011\"}\n  ]\n}"
	if !has(spaced, "held_removals", "leaf-011") {
		t.Error("the encoder with spaces")
	}
}

// An entry has one row for a device with several reasons, and the reasons are an array: the first `]` is no longer the end of the entry.
func TestTheRemovedCellFindsEveryDeviceWhoseEntryHasSeveralReasons(t *testing.T) {
	compact := `{"approve_id":"0123456789abcdef","held_removals":[{"device":"leaf-011","source":"lab","reasons":["no_address","attribute_lost"],"why":["a","b"]},` +
		`{"device":"leaf-012","source":"lab","reasons":["removed"]}],"approved_removals":[{"device":"leaf-001","reasons":["no_login","moved","address"]}]}`
	indented := "port49-inventory: a line before the answer\n{\n  \"approve_id\": \"0123456789abcdef\",\n  \"held_removals\": [\n    {\n      \"device\": \"leaf-011\",\n" +
		"      \"reasons\": [\n        \"no_address\",\n        \"attribute_lost\"\n      ]\n    },\n    {\n      \"device\": \"leaf-012\",\n      \"reasons\": [\"removed\"]\n    }\n  ]\n}\n"
	for name, out := range map[string]string{"compact": compact, "indented": indented} {
		for _, device := range []string{"leaf-011", "leaf-012"} {
			if !has(out, "held_removals", device) {
				t.Errorf("%s: %s is not found", name, device)
			}
		}
		if has(out, "held_removals", "leaf-01") || has(out, "approved_removals", "leaf-011") {
			t.Errorf("%s: a device that is not on the list is found", name)
		}
		if got := decode(out); got.ID != "0123456789abcdef" || len(got.Held) != 2 || len(got.Held[0].Reasons) != 2 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if !has(compact, "approved_removals", "leaf-001") {
		t.Error("the approved list")
	}
	if got := decode(compact).String(); got != "held_removals: leaf-011[no_address,attribute_lost] leaf-012[removed]; approved_removals: leaf-001[no_login,moved,address]; approve_id: 0123456789abcdef" {
		t.Errorf("the failure text: %s", got)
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
