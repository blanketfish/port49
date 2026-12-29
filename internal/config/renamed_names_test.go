package config

import (
	"fmt"
	"strings"
	"testing"
)

// An old key of the limits says its new name and the line, and the server does not start.
func TestAnOldLimitKeySaysTheNewOne(t *testing.T) {
	setKeyEnv(t)
	invPath := write(t, "inventory.yaml", inv)
	for _, c := range []struct{ old, now, want string }{
		{"max_connections_per_device", "per_nas_connections", "`per_nas_connections` is now called `max_connections_per_device`"},
	} {
		body := strings.Replace(fmt.Sprintf(sample, invPath), c.old, c.now, 1)
		_, err := Load(write(t, "port49d.yaml", body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.now, err, c.want)
		}
	}
}

// The same for the two caps of the broker's connections.
func TestAnOldBrokerCapKeySaysTheNewOne(t *testing.T) {
	for _, c := range []struct{ extra, want string }{
		{"  max_conns_per_principal: 4\n", "`max_conns_per_principal` is now called `max_connections_per_principal`"},
		{"  max_pending_conns_per_source: 16\n", "`max_pending_conns_per_source` is now called `max_pending_connections_per_source`"},
	} {
		if _, err := loadWith(t, brokerBlock+c.extra); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.extra, err)
		}
	}
}

// The CA of people's certificates is client_ca_file in an entry of broker.identity; the old names say so.
func TestAnOldClientCAKeySaysTheNewOne(t *testing.T) {
	old := strings.Replace(brokerBlock, "client_ca_file: /etc/port49/clients-ca.pem", "trust_anchor_file: /etc/port49/clients-ca.pem", 1)
	if _, err := loadWith(t, old); err == nil || !strings.Contains(err.Error(), "`trust_anchor_file` is now called `client_ca_file`") {
		t.Errorf("trust_anchor_file: %v", err)
	}
	alone := strings.Replace(brokerBlock, "  identity:\n    humans:\n      - {type: certificate, client_ca_file: /etc/port49/clients-ca.pem}\n",
		"  client_ca_file: /etc/port49/clients-ca.pem\n", 1)
	if _, err := loadWith(t, alone); err == nil || !strings.Contains(err.Error(), "`client_ca_file` is now called `broker.identity.humans[].client_ca_file`") {
		t.Errorf("broker-wide client_ca_file: %v", err)
	}
}

// The old word of a verifier's type is refused with the new one.
func TestAnOldVerifierTypeSaysTheNewOne(t *testing.T) {
	old := strings.Replace(brokerBlock, "type: certificate", "type: x509", 1)
	if _, err := loadWith(t, old); err == nil || !strings.Contains(err.Error(), "`x509` is now called `certificate`") {
		t.Errorf("type x509: %v", err)
	}
}
