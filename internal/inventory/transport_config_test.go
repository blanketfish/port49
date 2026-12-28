package inventory

import (
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/sot"
	"github.com/blanketfish/port49/internal/sot/sottest"
)

// A line lost from the configuration moves no device off TLS; a written
// transport: tcp does (spec §10, "A synced device's transport").
func TestALostConfigurationLineNeverMovesADeviceOffTLS(t *testing.T) {
	const line = " was on TLS, and nothing says tls or tcp for it now. If port49-inventory.yaml changed, put its " +
		"transport and transport_field lines back as they were, and restart port49-inventory."
	rig, nb, field := tlsRig(t)
	source := func(transport, field string) {
		rig.s.Sources = []Source{netboxSourceWith(t, rig, nb, "a", sot.Mapping{Transport: transport, TransportField: field})}
	}
	var fleet []string
	for i := 1; i <= 20; i++ {
		fleet = append(fleet, sottest.Name(i)+"=tls")
	}
	all := strings.Join(fleet, " ")
	source("tls", "")
	rig.wants(t, "transport: tls", "published", all)
	source("", "")
	res := rig.wants(t, "the line removed", "refused", all)
	if !strings.Contains(res.Reason, line) {
		t.Errorf("the reason: %s", res.Reason)
	}
	source("", "custom_fields.tacacs_transport")
	rig.wants(t, "transport: tls removed beside a field nobody filled", "refused", all)
	source("tls", "")
	rig.wants(t, "the line put back", "unchanged", all)
	source("tcp", "")
	held := rig.wants(t, "transport: tcp", "unchanged", all)
	if _, err := rig.s.Approve(t.Context(), "user:alice@example.com", held.HeldID, nil); err != nil || len(held.Held) != 20 {
		t.Fatalf("held %d, %v", len(held.Held), err)
	}
	rig.wants(t, "transport: tcp, allowed", "unchanged", "")

	one := sottest.Name(1)
	source("", "custom_fields.tacacs_transport")
	field(1, "tls")
	rig.wants(t, "one device moved by its field", "published", one+"=tls")
	source("", "")
	rig.wants(t, "transport_field removed", "published", one+"=tls_unconfirmed")
	source("", "custom_fields.tacacs_transport")
	rig.wants(t, "transport_field put back", "published", one+"=tls")
}
