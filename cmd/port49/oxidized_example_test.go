package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
)

// The Oxidized example, merged into a policy on the newest platform set, passes policy test and may read a Junos
// configuration, in a reply under 255 bytes; its Cisco and Arista role is unchanged there. On the test set 0.9.0, which sends Junos no
// rules, it still loads.
func TestTheOxidizedExampleBacksUpJunos(t *testing.T) {
	example := string(readFile(t, "../../examples/oxidized/policy.yaml"))
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yaml")
	if err := os.WriteFile(inv, []byte("devices:\n"+
		"  - {name: leaf-01, platform: arista_eos, addresses: [192.0.2.1]}\n"+
		"  - {name: srx-01, platform: juniper_junos, addresses: [192.0.2.2]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const keys = "key_groups: [{match: {cidr: 192.0.2.0/24}, key_ref: k}]\n" +
		"keys: {k: {current: {version: 1, secret_ref: \"file:/etc/port49/keys/k\"}}}\n"
	for set, report := range map[string]string{
		platform.DefaultSet:  "narrow shape, bits view view-configuration; deny-commands: everything; allow-commands: show **; the reply is 94 bytes\n",
		platformtest.Version: "report: unenforced_rules: ",
	} {
		pol := filepath.Join(dir, set+".yaml")
		body := "platform_set: " + set + "\n" + keys + example + `  - {subject: svc_oxidized, device: srx-01, command: "show configuration | display omit", expect: permit}
  - {subject: svc_oxidized, device: srx-01, command: "show version", expect: permit}
  - {subject: svc_oxidized, device: srx-01, command: "show system license keys", expect: permit}
  - {subject: svc_oxidized, device: srx-01, command: "configure", expect: deny}
  - {subject: svc_oxidized, device: srx-01, command: "set cli screen-length 0", expect: deny}
  - {subject: svc_oxidized, device: leaf-01, command: "show interfaces", expect: deny}
`
		if err := os.WriteFile(pol, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
		if code != 0 || !strings.Contains(out.String(), report) || !strings.Contains(out.String(), " tests, 0 failed") ||
			strings.Contains(out.String(), "may lock the user out") || strings.Contains(out.String(), "projection_argument_allow") {
			t.Errorf("set %s: code %d\n%s%s", set, code, out.String(), errb.String())
		}
	}
}
