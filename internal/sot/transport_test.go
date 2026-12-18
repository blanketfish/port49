package sot

import (
	"context"
	"strings"
	"testing"
)

const transportField = "custom_fields.tacacs_transport"

// Each recorded release gives a device its transport over both APIs: the
// field's, or the source's default, or a word no listener serves (spec §10,
// "A synced device's transport").
func TestASyncedDevicesTransport(t *testing.T) {
	restMap := map[string]string{"platform": "platform.slug"}
	for _, stack := range []string{"netbox-3.7", "netbox-4", "nautobot-1.6", "nautobot-2", "nautobot-3"} {
		for _, api := range []string{"graphql", "rest"} {
			m := Mapping{TransportField: transportField, Addresses: Addresses{Primary: true}}
			if api == "rest" && stack == "nautobot-1.6" {
				m.Map = restMap
			}
			fields := map[int]map[string]any{}
			want := []string{}
			for _, c := range []struct {
				value any
				want  string
			}{
				{"tls", "tls"}, {"tcp", "tcp"}, {nil, "tcp"}, {"", "tcp"}, {"  ", "tcp"}, {"TLS", "invalid"},
				{"tls 1.3", "invalid"}, {true, "invalid"}, {[]any{"tls"}, "invalid"}, {map[string]any{"value": "tls"}, "invalid"},
			} {
				want = append(want, c.want)
				fields[len(want)] = map[string]any{"tacacs_transport": c.value}
			}
			want = append(want, "tcp") // the last device has no such field
			src, s, out := source(t, stack, len(want), api, m)
			s.CustomFields = fields
			inv, err := src.Fetch(context.Background())
			if err != nil || len(inv.Devices) != len(want) {
				t.Fatalf("%s %s: %d devices, %v", stack, api, len(inv.Devices), err)
			}
			for i, d := range inv.Devices {
				if d.Transport != want[i] {
					t.Errorf("%s %s: field %#v: transport %q, want %q", stack, api, fields[i+1], d.Transport, want[i])
				}
			}
			if n := strings.Count(out.String(), "custom field tacacs_transport is not tcp or tls, so port49d refuses "+
				"it; write one of them"); n != 5 || strings.Contains(out.String(), "1.3") {
				t.Errorf("%s %s: %d notes, want 5 and no value: %s", stack, api, n, out)
			}
		}
	}
}

// The default is every device's, and the field wins over it; with no field
// the default is all there is.
func TestTheSourcesTransportIsTheDefault(t *testing.T) {
	for _, c := range []struct {
		name  string
		m     Mapping
		value any
		was   bool
		want  string
	}{
		{"nothing set", Mapping{}, "tls", false, "tcp"},
		{"nothing set, was on TLS", Mapping{}, nil, true, "tcp"},
		{"tls", Mapping{Transport: "tls"}, nil, false, "tls"},
		{"tls, and the field says tcp", Mapping{Transport: "tls", TransportField: transportField}, "tcp", true, "tcp"},
		{"tls, and the field is empty", Mapping{Transport: "tls", TransportField: transportField}, nil, true, "tls"},
		{"tcp, emptied", Mapping{Transport: "tcp", TransportField: transportField}, nil, true, "tls_unconfirmed"},
		{"tcp, emptied to blank", Mapping{TransportField: transportField}, " ", true, "tls_unconfirmed"},
		{"tcp, a typo on a TLS device", Mapping{TransportField: transportField}, "tsl", true, "tls_unconfirmed"},
		{"tls, a typo on a TLS device", Mapping{Transport: "tls", TransportField: transportField}, "tsl", true,
			"tls_unconfirmed"},
		{"tcp, confirmed", Mapping{TransportField: transportField}, "tcp", true, "tcp"},
		{"tls, confirmed", Mapping{TransportField: transportField}, "tls", true, "tls"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.m.Addresses.Primary = true
			src, s, out := source(t, "netbox-4", 1, "graphql", c.m)
			s.CustomFields = map[int]map[string]any{1: {"tacacs_transport": c.value}}
			src.WasOnTLS(map[string]bool{"leaf-01": c.was, "another": true})
			inv, err := src.Fetch(context.Background())
			if err != nil || len(inv.Devices) != 1 || inv.Devices[0].Transport != c.want {
				t.Fatalf("%+v %v, want %s", inv.Devices, err, c.want)
			}
			if said := strings.Contains(out.String(), "device leaf-01 was on TLS, and its custom field "+
				"tacacs_transport no longer says so, so port49d refuses it: write tls to keep TLS, or tcp to move it "+
				"to the shared key"); said != (c.want == "tls_unconfirmed") {
				t.Errorf("said %v: %s", said, out)
			}
		})
	}
}

// A field no device has a value in is pointed at once: it may be misspelled.
func TestAnUnusedTransportFieldIsPointedAt(t *testing.T) {
	m := Mapping{TransportField: transportField, Addresses: Addresses{Primary: true}}
	src, s, out := source(t, "netbox-4", 3, "graphql", m)
	src.Fetch(context.Background())
	src.Fetch(context.Background())
	if n := strings.Count(out.String(), "no device has a value in "+transportField+", so every device gets the "+
		"source's transport, tcp: if you filled it in, check the field's key"); n != 1 {
		t.Fatalf("said %d times: %s", n, out)
	}
	src, s, out = source(t, "netbox-4", 3, "graphql", m)
	s.CustomFields = map[int]map[string]any{2: {"tacacs_transport": "tls"}}
	src.Fetch(context.Background())
	if strings.Contains(out.String(), "no device has a value") {
		t.Fatalf("%s", out)
	}
}
