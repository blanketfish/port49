//go:build linux

package port49d

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/testpki"
)

// faultyPolicy loads, and has one of every fault a start says of a policy: a second factor no broker here
// verifies, an admin right with no roots, and people, groups and workloads nothing maps.
var faultyPolicy = strings.NewReplacer(
	"username: alice, token_ttl: 60s}]", "username: alice, token_ttl: 60s, api: [revoke_others]}\n"+
		"  - {name: g, group: netops, token_ttl: 60s}\n"+
		"  - {name: mg, workload_group: backup-hosts, token_ttl: 60s}\n"+
		"  - {name: wl, principal: [\"spiffe://port49.test/host/ox\"], username: wl, token_ttl: 60s}\n"+
		"  - {name: sa, principal: [\"system:serviceaccount:netops:oxidized\"], username: sa, token_ttl: 60s}",
	"subjects: [{", "subjects:\n  - {",
).Replace(minimalPolicy) + "defaults: {per_login_mfa: {accept: [idp_mfa]}}\n"

// faultyInventory has a device with no platform, one on no key group, and two one certificate could name.
const faultyInventory = `
devices:
  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1]}
  - {name: bare, addresses: [127.0.0.2]}
  - {name: keyless, platform: arista_eos, addresses: [10.9.9.9]}
  - {name: core, platform: arista_eos, addresses: [127.0.0.3], transport: tls}
  - {name: core.example.net, platform: arista_eos, addresses: [127.0.0.4], transport: tls}
key_groups:
  - {match: {cidr: 127.0.0.0/8}, key_ref: k}
`

// startOnly is what a start says that check-config does not print as a warning or a notice: what it opened,
// connected to or read from its last run, and the settings the operator wrote, said back.
var startOnly = []*regexp.Regexp{
	regexp.MustCompile(`^(broker listening|listening|metrics|RFC 9887 listener|RFC 8907 listener off) `),
	regexp.MustCompile(`^(signal received, draining|accounting spool drained, exiting)$`),
	regexp.MustCompile(`^identity: (humans|workloads): |^identity: keys refreshed `),
	regexp.MustCompile(`^broker: \d+ revocation\(s\) in force from `),
	regexp.MustCompile(`^broker: certificate status checking is disabled `),
	regexp.MustCompile(`^at most \d+ TACACS\+ connections from devices in the inventory at once[ ,]`),
	regexp.MustCompile(`^the open-file limit \d+ leaves room for `),
	regexp.MustCompile(`^tls_listener: anchors `),
	regexp.MustCompile(`^notice: RFC 9887 `),
	regexp.MustCompile(`^inventory at start: no earlier bundle `),
	regexp.MustCompile(`^broker: tls_ca_bundle_file \S+, sent to every client: `),
}

// sameLines fails for each line of start that check lacks and startOnly does not name.
func sameLines(t *testing.T, bin, start, check string) {
	t.Helper()
next:
	for _, l := range strings.Split(strings.TrimSpace(start), "\n") {
		text := strings.TrimPrefix(l, bin+": ")
		for _, re := range startOnly {
			if re.MatchString(text) {
				continue next
			}
		}
		if !strings.Contains(check, ": warning: "+text+"\n") && !strings.Contains(check, ": notice: "+text+"\n") {
			t.Errorf("the start says this and check-config does not:\n%s", l)
		}
	}
	if t.Failed() {
		t.Logf("check-config said:\n%s", check)
	}
}

func TestCheckConfigSaysEveryFaultTheStartSays(t *testing.T) {
	d := newDriftTree(t)
	d.setPolicy(t, func(s string) string {
		return strings.Replace(s, minimalPolicy[:strings.Index(minimalPolicy, "keys:")],
			faultyPolicy[:strings.Index(faultyPolicy, "keys:")], 1) + "defaults: {per_login_mfa: {accept: [idp_mfa]}}\n"
	})
	d.setInventory(t, faultyInventory)
	other, err := testpki.NewCA("Another CA", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(safeDir(t), "bundle.pem")
	overwrite(t, bundle, string(other.PEM()))
	d.setConfig(t, func(s string) string {
		s = strings.Replace(s, "  certificate_status: {disabled: true}\n", "  certificate_status: {disabled: true}\n"+
			"  device_identity: {dns_suffixes: [example.net]}\n", 1)
		return strings.Replace(s, "  identity: ", "  tls_ca_bundle_file: "+bundle+"\n  identity: ", 1)
	})
	start, check := warned(t, d)
	sameLines(t, "port49d", start, check)
	// The tree has the faults it claims.
	for _, want := range []string{
		"and this broker verifies none: ", "no attestation roots are loaded", "device bare () is quarantined",
		"device keyless (arista_eos) is refused", "1 group subjects (g) mint for no one",
		"1 workload_group subjects (mg) mint for no one", "1 workload identities mint for no one",
		"1 service account identities mint for no one", "cannot be identified", "no CA bundle is sent",
	} {
		if !strings.Contains(check, want) {
			t.Errorf("check-config does not say %q:\n%s", want, check)
		}
	}
}

// With no TLS listener a device on that transport is never served.
func TestCheckConfigSaysWhichDevicesNoListenerServes(t *testing.T) {
	d := newDriftTree(t)
	d.setConfig(t, func(s string) string { return s[:strings.Index(s, "tls_listener:")] })
	d.setInventory(t, "devices:\n  - {name: leaf1, platform: arista_eos, addresses: [127.0.0.1], transport: tls}\n"+
		"key_groups:\n  - {match: {cidr: 127.0.0.0/8}, key_ref: k}\n")
	start, check := warned(t, d)
	sameLines(t, "port49d", start, check)
	if !strings.Contains(check, "warning: 1 devices have transport tls and port49d serves no tls_listener") {
		t.Errorf("check-config:\n%s", check)
	}
}

// A notice is not a fault: a clean tree's total says the checks pass.
func TestCheckConfigNoticesAreNotWarnings(t *testing.T) {
	d := newDriftTree(t)
	start, check := warned(t, d)
	sameLines(t, "port49d", start, check)
	if !strings.Contains(check, "check-config: notice: policy: key_groups are read from the inventory file") ||
		warningLines(check) > baselineWarnings || !strings.Contains(check, "1 warning, 1 notice") {
		t.Errorf("check-config:\n%s", check)
	}
}

// port49-broker says the same faults, the unknown platform among them, which port49d writes records for.
func TestPort49BrokerAndItsCheckSayTheSameFaults(t *testing.T) {
	var out syncBuffer
	e, o := stderr, stdout
	t.Cleanup(func() { stderr, stdout = e, o })
	stderr, stdout = &out, io.Discard
	f := splitFleet(t)
	overwrite(t, f.inventory, genericRunInventory)
	raw, err := os.ReadFile(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	writePolicyFile(t, f.policy, string(raw)+"defaults: {per_login_mfa: {accept: [idp_mfa]}}\n")
	_, stop := startBroker(t, f.broker, &out, 1)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	var chk bytes.Buffer
	if n := checkConfig(f.broker, config.RoleBroker, &chk); n != 0 {
		t.Fatalf("%d refusals:\n%s", n, chk.String())
	}
	for _, want := range []string{`platform "nokia_srlinux" (1 device) is unknown, `,
		"broker: per_login_mfa: 2 device(s) require accept [idp_mfa], and this broker verifies none: "} {
		if strings.Count(out.String(), "port49-broker: "+want) != 1 {
			t.Errorf("the start does not say %q once:\n%s", want, out.String())
		}
		if strings.Count(chk.String(), "port49-broker check-config: warning: "+want) != 1 {
			t.Errorf("the check does not say %q once:\n%s", want, chk.String())
		}
	}
}

// A CRL source whose issuer_file does not load stops a start, so the check refuses it too.
func TestCheckConfigRefusesACertificateStatusTheStartRefuses(t *testing.T) {
	for name, edit := range map[string]func(s, junk string) string{
		"the broker's": func(s, junk string) string {
			return strings.Replace(s, "  certificate_status:\n    disabled: true\n", "  certificate_status:\n    crls:\n"+
				"      - {name: corp, file: /nonexistent/corp.crl, issuer_file: "+junk+"}\n", 1)
		},
		"the TLS listener's": func(s, junk string) string {
			head, tail, _ := strings.Cut(s, "tls_listener:")
			return head + "tls_listener:" + regexp.MustCompile(`certificate_status: \{disabled: true\}`).ReplaceAllString(tail,
				"state_dir: "+filepath.Dir(junk)+"\n  certificate_status:\n    crls:\n      - {name: corp, file: /nonexistent/corp.crl, issuer_file: "+junk+"}")
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDriftTree(t)
			junk := filepath.Join(safeDir(t), "issuer.pem")
			overwrite(t, junk, "junk\n")
			before, _ := os.ReadFile(d.cfgPath)
			d.setConfig(t, func(s string) string { return edit(s, junk) })
			if after, _ := os.ReadFile(d.cfgPath); bytes.Equal(before, after) {
				t.Fatalf("the config was not changed:\n%s", before)
			}
			_, startErr := runExpectingRefusal(t, d.cfgPath)
			var check bytes.Buffer
			n := checkConfig(d.cfgPath, config.RoleDaemon, &check)
			if startErr == nil || n != 1 || !strings.Contains(check.String(), "port49d: "+startErr.Error()+"\n") {
				t.Errorf("start: %v\ncheck (%d):\n%s", startErr, n, check.String())
			}
		})
	}
}
