package bundle

import (
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/policy"
)

// bySite gives each site a key set of its own; next is room's successor, which still accepts room's key until 2026-12-31.
const bySite = `
platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles: [{name: r, privilege: readonly, permit: [show **]}]
subjects: [{name: s, principal: ["user:alice@example.com"], username: alice, token_ttl: 60s}]
grants: [{subject: s, scope: all_devices, roles: [r]}]
key_groups:
  - {match: {attributes: {site: room}}, key_ref: room}
  - {match: {attributes: {site: core}}, key_ref: core}
  - {match: {attributes: {site: next}}, key_ref: next}
keys:
  room: {current: {version: 1, secret_ref: env:ROOM}}
  core: {current: {version: 1, secret_ref: env:CORE}}
  next:
    current: {version: 2, secret_ref: env:NEXT}
    accept: [{version: 1, secret_ref: env:ROOM, retire_after: 2026-12-31}]
`

func sites(t *testing.T, policyText string, at ...string) *policy.Policy {
	t.Helper()
	var inv admission.Inventory
	for _, a := range at {
		name, site, _ := strings.Cut(a, "=")
		d := dev(name, "10.0.0."+name[2:], map[string]string{"site": site})
		d.Transport = admission.TransportTCP
		if site == "tls" {
			d.Transport = admission.TransportTLS
		}
		inv.Devices = append(inv.Devices, d)
	}
	p, err := Parse([]byte(policyText), inv, policy.Env{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConnectionChanges(t *testing.T) {
	before, after := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	old := sites(t, bySite, "sw1=room", "sw2=room", "sw3=tls", "sw4=room", "sw5=room", "sw6=nowhere", "sw7=room", "sw8=room")
	new := sites(t, bySite, "sw8=tls", "sw1=core", "sw2=next", "sw3=room", "sw4=room", "sw5=nowhere", "sw6=core", "sw9=core")
	text := func(cs []ConnectionChange) string { return ChangesText(cs) }
	if got := text(ConnectionChanges(old, new, before)); got != "from TLS to the TACACS+ key, which is less secure: 1 device (sw3); "+
		"key room → core: 1 device (sw1); from the TACACS+ key to TLS: 1 device (sw8)" {
		t.Errorf("before the old key's end: %s", got)
	}
	// Once room's key has retired from next, a device that moves there can't log in with it.
	if got := text(ConnectionChanges(old, new, after)); !strings.Contains(got, "key room → next: 1 device (sw2)") {
		t.Errorf("after the old key's end: %s", got)
	}
	// Another set with the same secret under another reference counts: nothing here reads a secret.
	if got := ConnectionChanges(old, sites(t, bySite, "sw1=room"), before); len(got) != 0 {
		t.Errorf("a removal counts: %+v", got)
	}
}

// A key set that was renamed, with the same references, is the same key.
func TestARenamedKeySetIsNoChange(t *testing.T) {
	renamed := strings.NewReplacer("key_ref: room", "key_ref: hall", "  room: {", "  hall: {").Replace(bySite)
	if got := ConnectionChanges(sites(t, bySite, "sw1=room"), sites(t, renamed, "sw1=room"), time.Now()); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestAChangeThePolicyMakesAloneIsNotTheInventorys(t *testing.T) {
	moved := strings.Replace(bySite, "{match: {attributes: {site: room}}, key_ref: room}", "{match: {attributes: {site: room}}, key_ref: core}", 1)
	old := sites(t, bySite, "sw1=room", "sw2=room", "sw3=core")
	base := sites(t, moved, "sw1=room", "sw2=room", "sw3=core")
	new := sites(t, moved, "sw1=room", "sw2=tls", "sw3=core")
	if _, got := SplitConnectionChanges(old, base, new, time.Now()); len(got) != 1 || got[0].Device != "sw2" {
		t.Errorf("%+v", got)
	}
	if _, got := SplitConnectionChanges(old, nil, new, time.Now()); len(got) != 2 {
		t.Errorf("with no base: %+v", got)
	}
}

func TestChangeIDNamesExactlyOneList(t *testing.T) {
	a := []ConnectionChange{{Device: "sw1", From: "key room", To: "key core"}, {Device: "sw2", From: "key room", To: "key core"}}
	const want = "6bf86b109e655762"
	if got := ChangeID(a); got != want {
		t.Errorf("the ID is %s, want %s: an ID that an operator wrote down no longer fits", got, want)
	}
	back := []ConnectionChange{{Device: "sw1", From: "key core", To: "key room"}, {Device: "sw2", From: "key core", To: "key room"}}
	if ChangeID(a) == ChangeID(a[:1]) || ChangeID(a) == ChangeID(back) {
		t.Error("another list has the same ID")
	}
}
