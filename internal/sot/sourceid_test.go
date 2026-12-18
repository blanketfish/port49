package sot

import (
	"strings"
	"testing"
)

// A device whose name can't be printed carries its ID, over either API; another carries none.
func TestADeviceWithNoUsableNameCarriesItsID(t *testing.T) {
	p, _, err := Detect(Version{Product: "netbox", Major: 4, Minor: 1, Text: "4.1.0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ body, want string }{
		{`{"id": 1234, "name": null}`, "1234"},
		{`{"id": "1234", "name": "pdu rack 4"}`, "1234"},
		{`{"id": "2f1c7a3e-0000-4000-8000-00000000000a", "name": ""}`, "2f1c7a3e-0000-4000-8000-00000000000a"},
		{`{"id": "12\n34", "name": null}`, ""},
		{`{"id": "` + strings.Repeat("a", 65) + `", "name": null}`, ""},
		{`{"name": null}`, ""},
		{`{"id": 1234, "name": "leaf-01"}`, ""},
	} {
		if d, _, _ := (Mapping{}).device(p, "rest", raw(t, c.body)); d.SourceID != c.want {
			t.Errorf("%s: ID %q, want %q", c.body, d.SourceID, c.want)
		}
	}
}
