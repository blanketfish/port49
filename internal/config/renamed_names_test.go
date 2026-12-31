package config

import (
	"fmt"
	"strings"
	"testing"
	"time"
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
	_, err := loadWith(t, alone)
	if err == nil || !strings.Contains(err.Error(), "a broker needs broker.identity") ||
		!strings.Contains(err.Error(), "client_ca_file: /etc/port49/clients-ca.pem}") {
		t.Errorf("broker-wide client_ca_file: %v", err)
	} else {
		// the lines in the message, put where the key was, load
		lines := err.Error()[strings.Index(err.Error(), "  identity:"):]
		fixed := strings.Replace(alone, "  client_ca_file: /etc/port49/clients-ca.pem\n", lines+"\n", 1)
		if _, err := loadWith(t, fixed); err != nil {
			t.Errorf("the lines of the message do not load: %v\n%s", err, lines)
		}
	}
}

// The old word of a verifier's type is refused with the new one.
func TestAnOldVerifierTypeSaysTheNewOne(t *testing.T) {
	old := strings.Replace(brokerBlock, "type: certificate", "type: x509", 1)
	if _, err := loadWith(t, old); err == nil || !strings.Contains(err.Error(), "`x509` is now called `certificate`") {
		t.Errorf("type x509: %v", err)
	}
}

// The identity port49d signs in to etcd with is etcd.port49d; the old key says so.
func TestAnOldEtcdIdentityKeySaysTheNewOne(t *testing.T) {
	old := strings.Replace(daemonRoleYAML(t), "      port49d: {", "      daemon: {", 1)
	if _, err := loadDaemonRole(t, old); err == nil || !strings.Contains(err.Error(), "`daemon` is now called `port49d`") {
		t.Errorf("etcd daemon: %v", err)
	}
}

// The three session keys that said ceiling say their new names.
func TestAnOldSessionKeySaysTheNewOne(t *testing.T) {
	for old, want := range map[string]string{
		"ceiling_warning: 5m":                        "`ceiling_warning` is now called `end_warning`",
		"ceiling_warning_platforms: [juniper_junos]": "`ceiling_warning_platforms` is now called `end_warning_platforms`",
		"staleness_ceiling: 2h":                      "`staleness_ceiling` is now called `stale_after`",
	} {
		if _, err := loadWith(t, "session: {"+old+"}\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", old, err)
		}
	}
}

// policy_file and policy_watch_interval are top-level keys in both files. Eight configs, each with what the same config loaded
// before the move (the file, the interval, or the refusal), and then the old places, which say where the keys go.
func TestThePolicyFileKeysAreAtTheTopLevel(t *testing.T) {
	daemon := func(edit func(string) string) (Config, error) { return loadDaemonRole(t, edit(daemonRoleYAML(t))) }
	broker := func(edit func(string) string) (Config, error) { return loadBrokerRole(t, edit(brokerRoleYAML(t))) }
	same := func(s string) string { return s }
	withInterval := func(v string) func(string) string {
		return func(s string) string {
			return strings.Replace(s, "policy_file: /etc/port49/policy.yaml\n", "policy_file: /etc/port49/policy.yaml\npolicy_watch_interval: "+v+"\n", 1)
		}
	}
	policyOf := func(c Config) (string, time.Duration) {
		if c.Policy == nil {
			return "", 0
		}
		return c.Policy.File, c.Policy.WatchInterval
	}
	for _, c := range []struct {
		name     string
		load     func() (Config, error)
		file     string
		interval time.Duration
		refusal  string
	}{
		{"port49d with a policy file", func() (Config, error) { return daemon(same) }, "/etc/port49/policy.yaml", 5 * time.Second, ""},
		{"port49d with an interval", func() (Config, error) { return daemon(withInterval("30s")) }, "/etc/port49/policy.yaml", 30 * time.Second, ""},
		{"port49d with an interval that is too short", func() (Config, error) { return daemon(withInterval("500ms")) }, "", 0,
			"policy_watch_interval must be between 1s and 5m"},
		{"port49d with an interval and no file", func() (Config, error) {
			return daemon(func(s string) string {
				return strings.Replace(s, "policy_file: /etc/port49/policy.yaml\n", "policy_watch_interval: 10s\n", 1)
			})
		}, Layout.PolicyFile(), 10 * time.Second, ""},
		{"port49-broker with a policy file", func() (Config, error) { return broker(same) }, "/etc/port49/policy.yaml", 5 * time.Second, ""},
		{"port49-broker with an interval", func() (Config, error) { return broker(withInterval("30s")) }, "/etc/port49/policy.yaml", 30 * time.Second, ""},
		{"the lab's mode: keys and no policy file", func() (Config, error) {
			return Load(write(t, "lab.yaml", fmt.Sprintf(sample, write(t, "inventory.yaml", inv))))
		}, "", 0, ""},
		{"keys and an interval, no policy file", func() (Config, error) {
			return Load(write(t, "lab-interval.yaml", fmt.Sprintf(sample, write(t, "inventory.yaml", inv))+"policy_watch_interval: 10s\n"))
		}, "", 0, "policy_watch_interval has no policy_file to apply to"},
		{"keys beside a policy file", func() (Config, error) {
			return Load(write(t, "both.yaml", fmt.Sprintf(sample, write(t, "inventory.yaml", inv))+"policy_file: /p.yaml\n"))
		}, "", 0, "keys: belongs in the policy file when port49d has a policy: move the block into /p.yaml and remove it here"},
	} {
		setKeyEnv(t)
		cfg, err := c.load()
		if c.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), c.refusal) {
				t.Errorf("%s: got %v, want %q", c.name, err, c.refusal)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if f, i := policyOf(cfg); f != c.file || i != c.interval {
			t.Errorf("%s: the policy file is %q every %s, want %q every %s", c.name, f, i, c.file, c.interval)
		}
		if cfg.Broker != nil && (cfg.Broker.PolicyFile != c.file || cfg.Broker.PolicyWatchInterval != c.interval) {
			t.Errorf("%s: the broker reads %q every %s, want %q every %s", c.name, cfg.Broker.PolicyFile, cfg.Broker.PolicyWatchInterval, c.file, c.interval)
		}
	}
	// The old places say where the keys go.
	for _, c := range []struct {
		name string
		raw  string
		want string
	}{
		{"policy block", strings.Replace(daemonRoleYAML(t), "policy_file: /etc/port49/policy.yaml\n", "policy: {file: /etc/port49/policy.yaml}\n", 1),
			"`policy:` is now `policy_file:`, with `policy_watch_interval:` beside it, written at the top level"},
		{"policy_file inside broker", strings.Replace(brokerRoleYAML(t), "broker:\n", "broker:\n  policy_file: /etc/port49/policy.yaml\n", 1),
			"`policy_file` is no longer inside `broker:`: write it at the top level, beside `broker:`"},
		{"policy_watch_interval inside broker", strings.Replace(brokerRoleYAML(t), "broker:\n", "broker:\n  policy_watch_interval: 5s\n", 1),
			"`policy_watch_interval` is no longer inside `broker:`: write it at the top level, beside `broker:`"},
	} {
		setKeyEnv(t)
		var err error
		if strings.Contains(c.name, "inside") {
			_, err = loadBrokerRole(t, c.raw)
		} else {
			_, err = loadDaemonRole(t, c.raw)
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
			continue
		}
		// the message says what to do: no "use the new name" after it
		if strings.Contains(err.Error(), "use the new name") || strings.HasSuffix(err.Error(), "; ") {
			t.Errorf("%s: %v ends with a second instruction", c.name, err)
		}
	}
}

// The list of workload verifiers was called machines; the old key says so, with its line, and the new one loads.
func TestTheOldWorkloadsKeySaysTheNewOne(t *testing.T) {
	list := "  identity:\n    humans:\n      - {type: certificate, client_ca_file: /etc/port49/clients-ca.pem}\n    %s:\n" +
		"      - {type: certificate, client_ca_file: /etc/port49/workload-ca.pem, spiffe_trust_domains: [corp.example.com]}\n"
	if _, err := loadWith(t, brokerWithIdentityRaw(fmt.Sprintf(list, "workloads"))); err != nil {
		t.Fatalf("the new key: %v", err)
	}
	_, err := loadWith(t, brokerWithIdentityRaw(fmt.Sprintf(list, "machines")))
	if err == nil || !strings.Contains(err.Error(), "`machines` is now called `workloads`") || !strings.Contains(err.Error(), "line ") {
		t.Errorf("machines: %v", err)
	}
}
