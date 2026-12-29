package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
	"github.com/blanketfish/port49/internal/policy"
)

// `port49 platform list` prints every platform with where its adapter comes
// from, how it was verified and what it authorizes (spec §8); with a policy,
// its blocks are named for what they are, and an adapter a block changed is
// not the one anybody verified.
func TestPlatformListSaysWhereEachAdapterComesFrom(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "list"}, &out, &errb); code != 0 ||
		!strings.HasPrefix(out.String(), "PLATFORM") || strings.Count(out.String(), "built-in") != 4 ||
		listRow(out.String(), "juniper_junos") != "juniper_junos built-in containerlab session" ||
		listRow(out.String(), "arista_eos") != "arista_eos built-in containerlab session,commands" ||
		listRow(out.String(), "cisco_nxos") != "cisco_nxos built-in containerlab session,commands" ||
		listRow(out.String(), "cisco_iosxe") != "cisco_iosxe built-in containerlab session,commands" {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	blocks := "platforms:\n  arista_eos: {entity_classes: {uplink: ['^Ethernet49$']}}\n" +
		"  whitebox_nos: {based_on: arista_eos}\n  meinberg_lantime: {supports: [session]}\n"
	if err := os.WriteFile(pol, append([]byte(blocks), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	// A device on a platform nothing adapts is rendered with the pinned set's
	// generic adapter, and the tools say so rather than that it has none.
	fortinet := "devices:\n  - {name: fw-01, platform: fortinet_fortios, addresses: [10.0.0.2]}\n"
	if err := os.WriteFile(inv, []byte(strings.Replace(string(readFile(t, inv)), "devices:\n", fortinet, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"platform", "list", "--policy", pol, "--inventory", inv}, &out, &errb); code != 0 {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
	for name, want := range map[string]string{"arista_eos": "overridden — session,commands",
		"meinberg_lantime": "local — session", "whitebox_nos": "variant — session,commands",
		"fortinet_fortios": "generic — session"} {
		if got := listRow(out.String(), name); got != name+" "+want {
			t.Errorf("%s: %q in\n%s", name, got, out.String())
		}
	}
	// show prints what the daemon renders: the block merged over the set, a
	// variant's inherited keys, and the generic adapter for the rest.
	for name, wants := range map[string][]string{
		"arista_eos":       {"# arista_eos: overridden, platform set " + platform.DefaultSet + "\n", "      uplink:\n        - ^Ethernet49$\n", "      physical:\n"},
		"whitebox_nos":     {"# whitebox_nos: variant, platform set " + platform.DefaultSet + "\n", "      physical:\n"},
		"fortinet_fortios": {"# fortinet_fortios: generic, platform set " + platform.DefaultSet + "\n", "    supports:\n      - session\n"},
	} {
		out.Reset()
		if code := run([]string{"platform", "show", "--policy", pol, "--inventory", inv, name}, &out, &errb); code != 0 {
			t.Fatalf("%s: code %d %s", name, code, errb.String())
		}
		for _, want := range wants {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: missing %q in\n%s", name, want, out.String())
			}
		}
	}
	generic, _ := platform.Generic(platform.DefaultSet)
	if got := parseExport(t, "fortinet_fortios", "--policy", pol, "--inventory", inv); !reflect.DeepEqual(got, generic) {
		t.Errorf("fortinet_fortios exports\n%+v\nwant the generic adapter\n%+v", got, generic)
	}
	if code := run([]string{"platform", "show", "--policy", pol, "--inventory", inv, "junos"}, &out, &errb); code != 1 {
		t.Errorf("a platform neither adapted nor in the inventory: code %d", code)
	}
	if code := run([]string{"platform", "list", "--set", platform.DefaultSet, "--policy", pol, "--inventory", inv}, &out, &errb); code != 2 {
		t.Errorf("--set with --policy: code %d", code)
	}
	if code := run([]string{"platform", "list", "--set", "0.1.0"}, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "--set must be a version this port49 has: 0.9.0, ") {
		t.Fatalf("code %d %s", code, errb.String())
	}
}

// `show` prints the adapter as a file writes it, headed by where it came from
// and followed by the built-in redaction; `export` prints the file alone, and
// what it prints is the adapter again when read back (spec §8).
func TestPlatformShowAndExportPrintTheAdapter(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "show", "cisco_iosxe"}, &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	for _, want := range []string{"# cisco_iosxe: built-in, platform set 1.4.0\n", "      operator:\n        - priv-lvl=7\n",
		"    accepted_attributes:\n      - priv-lvl\n", "      - privilege exec level 7 clear counters\n",
		"    verified: containerlab\n",
		"#   {match: ['**'], after: secret}\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
	// show prints a shipped check's plain says, as check-config does; the set's file keeps its own, which
	// export writes (the round trip below).
	if flat := strings.Join(strings.Fields(out.String()), " "); !strings.Contains(flat, "End the list in local") ||
		strings.Contains(flat, "the command method list falls back") {
		t.Errorf("show does not print the plain says:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "a URL's password") || !strings.Contains(out.String(), "a credential in its query string") {
		t.Errorf("the footer does not say a URL's password is removed:\n%s", out.String())
	}
	for _, name := range platform.Names() {
		// export writes a block, and a block never claims the lab's
		// verification (spec §8): the one key it leaves out.
		want, _ := platform.DialectFor(name)
		want.Verified = ""
		if got := parseExport(t, name); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	if code := run([]string{"platform", "show", "junos"}, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), `port49 has no settings for the platform "junos"; the platforms are arista_eos,`) {
		t.Fatalf("code %d %s", code, errb.String())
	}
}

// A verified adapter exported is a block that pastes back into a policy: it
// leaves out `verified`, which a block may not set, and pasted back it is an
// override the list prints unverified (spec §8). The set export --all writes
// keeps it.
func TestPlatformExportOfAVerifiedAdapterPastesBack(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "cisco_iosxe"}, &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	if strings.Contains(out.String(), "verified") {
		t.Fatalf("export claims the lab's verification:\n%s", out.String())
	}
	if err := os.WriteFile(pol, append(out.Bytes(), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"platform", "list", "--policy", pol, "--inventory", inv}, &out, &errb); code != 0 ||
		listRow(out.String(), "cisco_iosxe") != "cisco_iosxe overridden — session,commands" {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
	dir := t.TempDir()
	if code := run([]string{"platform", "export", "--all", "--dir", dir}, &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	if file := string(readFile(t, filepath.Join(dir, "cisco_iosxe.yaml"))); !strings.Contains(file, "    verified: containerlab\n") {
		t.Errorf("the set's file drops verified:\n%s", file)
	}
}

// `export` writes a block's fallback text under fallback, where the block
// wrote it, and never fallback_note, which a block may not set: pasted back
// as the policy's block, the export loads with the same note and exports the
// same again (spec §8, §12). `show` prints both, the set's measured text and
// the note apart.
func TestPlatformExportPastesBackWithTheFallbackNote(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	block := "platforms:\n  arista_eos: {fallback: {admin: \"read-only in practice\"}}\n"
	if err := os.WriteFile(pol, append([]byte(block), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	export := func() string {
		t.Helper()
		var out, errb bytes.Buffer
		if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "arista_eos"}, &out, &errb); code != 0 {
			t.Fatalf("code %d %s", code, errb.String())
		}
		return out.String()
	}
	first := export()
	if strings.Contains(first, "fallback_note") || !strings.Contains(first, "    fallback:\n      admin: read-only in practice # operator note, not measured\n") {
		t.Fatalf("export:\n%s", first)
	}
	if err := os.WriteFile(pol, append([]byte(first), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if again := export(); again != first {
		t.Errorf("pasted back, the export changed:\n%s\nwas\n%s", again, first)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "show", "--policy", pol, "--inventory", inv, "arista_eos"}, &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	for _, want := range []string{"    fallback:\n      admin: 'network-admin, of the commands measured: clear counters ran, clear ip bgp * passed authorization (BGP inactive on the lab node), configuration changed'\n",
		"    fallback_note:\n      admin: read-only in practice\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("show: missing %q in\n%s", want, out.String())
		}
	}
}

// `export --all` writes a platform set, which carries only what the lab
// measured: a policy block's note is not written into it, and the set's text
// is (spec §8).
func TestPlatformExportAllWritesNoOperatorNote(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	block := "platforms:\n  arista_eos: {fallback: {admin: \"read-only in practice\"}}\n"
	if err := os.WriteFile(pol, append([]byte(block), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--all", "--dir", dir, "--policy", pol, "--inventory", inv}, &out,
		&errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	file := string(readFile(t, filepath.Join(dir, "arista_eos.yaml")))
	if strings.Contains(file, "read-only in practice") || strings.Contains(file, "fallback_note") ||
		!strings.Contains(file, "      admin: 'network-admin, of the commands measured: clear counters ran, clear ip bgp * passed authorization (BGP inactive on the lab node), configuration changed'\n") {
		t.Errorf("arista_eos.yaml:\n%s", file)
	}
}

// Exporting reads the adapter and changes nothing in it: the fold writes a
// copy of the fallback map.
func TestAdapterFileLeavesTheAdapterAlone(t *testing.T) {
	d, _ := platform.DialectFor("arista_eos")
	d.FallbackNote = map[string]string{"admin": "read-only in practice"}
	want := platform.SpecOf(d).Over(platform.Dialect{})
	for _, mode := range []exportMode{exportShow, exportBlock, exportSet} {
		if _, err := adapterFile("arista_eos", d, mode); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(d, want) {
			t.Fatalf("mode %d changed the adapter: %+v", mode, d.Fallback)
		}
	}
}

// `export --all --dir` writes one file per platform, and the directory is a
// platform set LoadSets reads back as the one it was written from: a file
// fit for platforms/ in an upstream pull request.
func TestPlatformExportAllWritesASet(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "1.4.0")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--all", "--dir", dir}, &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	sets, err := platform.LoadSets(os.DirFS(root))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := platform.Set(platform.DefaultSet)
	if !reflect.DeepEqual(sets["1.4.0"], want) {
		t.Fatalf("the exported set reads back differently:\n%+v", sets["1.4.0"])
	}
	// A directory already holding files would read back as a different set.
	if code := run([]string{"platform", "export", "--all", "--dir", dir}, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "is not empty") {
		t.Errorf("a second export into %s: code %d %s", dir, code, errb.String())
	}
	for _, args := range [][]string{{"platform", "show", "--all", "--dir", dir}, {"platform", "export", "--all"},
		{"platform", "export"}, {"platform", "list", "extra"}, {"platform"}, {"platform", "upgrad"}} {
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%q: code %d", args, code)
		}
	}
}

// parseExport runs `platform export` for name and reads what it prints back
// as an adapter file, laid over nothing.
func parseExport(t *testing.T, name string, flags ...string) platform.Dialect {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(append(append([]string{"platform", "export"}, flags...), name), &out, &errb); code != 0 {
		t.Fatalf("%s: code %d %s", name, code, errb.String())
	}
	specs, err := platform.ParseSpecs(out.Bytes())
	if err != nil {
		t.Fatalf("%s: %v\n%s", name, err, out.String())
	}
	return specs[name].Over(platform.Dialect{})
}

// listRow is the `platform list` line for name, its columns joined by one
// space, so a test does not depend on how wide another row made them.
func listRow(out, name string) string {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == name {
			return strings.Join(f, " ")
		}
	}
	return ""
}

// `port49 platform upgrade` reports what moving the pin changes and, with
// --write, rewrites the pin alone. A policy that names no set, or one port49 does not have, is refused as every
// command refuses it, and nothing is written.
func TestPlatformUpgradeMovesThePin(t *testing.T) {
	pol, inv := policyFixture(t)
	good := readFile(t, pol)
	unpinned := bytes.Replace(good, []byte("platform_set: 1.4.0\n"), nil, 1)
	// No platform_set: the line to write is in the refusal, and the file stays as it is, with --write too.
	if err := os.WriteFile(pol, unpinned, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, write := range []bool{false, true} {
		args := []string{"platform", "upgrade", "--policy", pol, "--inventory", inv, "--to", platform.DefaultSet}
		if write {
			args = append(args, "--write")
		}
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 || !strings.Contains(errb.String(), "platform_set is missing") ||
			!strings.Contains(errb.String(), "Write platform_set: "+platform.DefaultSet+" at the top of the policy file") ||
			strings.Contains(errb.String(), "compared with") || out.Len() != 0 {
			t.Fatalf("--write %v: code %d\n%s%s", write, code, out.String(), errb.String())
		}
		if got := readFile(t, pol); !bytes.Equal(got, unpinned) {
			t.Fatalf("--write %v: a refused move wrote the file: %s", write, got)
		}
	}
	// A move from a set that is there changes the line alone.
	old := append([]byte("platform_set: "+platformtest.Version+"\n"), unpinned...)
	if err := os.WriteFile(pol, old, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "upgrade", "--policy", pol, "--inventory", inv, "--to", platform.DefaultSet, "--write"},
		&out, &errb); code != 0 || !strings.HasPrefix(out.String(), "platform_set "+platformtest.Version+" -> "+platform.DefaultSet+"\n") {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
	pinned := readFile(t, pol)
	if want := "platform_set: " + platform.DefaultSet + "\n" + string(unpinned); string(pinned) != want {
		t.Fatalf("%s", pinned)
	}
	if code := run([]string{"platform", "upgrade", "--policy", pol, "--inventory", inv, "--to", "9.9.9", "--write"},
		&out, &errb); code != 1 || !strings.Contains(errb.String(), "--to must be a version this port49 has: 0.9.0, ") ||
		strings.Contains(errb.String(), "9.9.9") {
		t.Fatalf("code %d %s", code, errb.String())
	}
	if got := readFile(t, pol); !bytes.Equal(got, pinned) {
		t.Fatalf("a refused move wrote the file: %s", got)
	}
	// A pin port49 does not have leaves nothing to compare against: the refusal says what to write.
	gone := append([]byte("platform_set: 0.8.0\n"), unpinned...)
	if err := os.WriteFile(pol, gone, 0o600); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := run([]string{"platform", "upgrade", "--policy", pol, "--inventory", inv, "--to", platform.DefaultSet, "--write"}, &out,
		&errb); code != 1 || !strings.Contains(errb.String(), "platform_set: this port49 has no platform set 0.8.0. It has ") ||
		strings.Contains(errb.String(), "ships both sets") {
		t.Fatalf("code %d %s", code, errb.String())
	}
	if got := readFile(t, pol); !bytes.Equal(got, gone) {
		t.Fatalf("a refused move wrote the file: %s", got)
	}
	if code := run([]string{"platform", "upgrade", "--policy", pol, "--inventory", inv}, &out, &errb); code != 2 {
		t.Fatalf("no --to: code %d", code)
	}
}

// The upgrade report prints, for a gated key the move changes, the generic
// adapter's included, the acknowledge: entry that clears it, bound to the new
// value's sha256; pasted into the moved file, it acknowledges the move. This
// build ships one set, so the environment stands up a second.
func TestTheUpgradeReportPrintsPasteReadyAcknowledgments(t *testing.T) {
	pol, inv := policyFixture(t)
	devices, err := admission.LoadFile(inv)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := platform.Set(platform.DefaultSet)
	second, _ := platform.Set(platform.DefaultSet)
	eos := second["arista_eos"]
	eos.DeviceConfig = append(eos.DeviceConfig, "aaa accounting exec default start-stop group port49")
	second["arista_eos"] = eos
	g1, _ := platform.Generic(platform.DefaultSet)
	g2, _ := platform.Generic(platform.DefaultSet)
	g2.StripCR = !g2.StripCR
	e := policy.Env{Devices: devices.Devices, Sets: map[string]map[string]platform.Dialect{platform.DefaultSet: first,
		"9.0.0": second}, Generics: map[string]platform.Dialect{platform.DefaultSet: g1, "9.0.0": g2}}
	raw := readFile(t, pol)
	before, err := policy.Parse(raw, e)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := policy.SetPlatformSet(raw, "9.0.0")
	if err != nil {
		t.Fatal(err)
	}
	after, err := policy.Parse(moved, e)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var out bytes.Buffer
	upgradeReport(&out, before, after, now)
	newValue, _ := json.Marshal(eos.DeviceConfig)
	entry := fmt.Sprintf("{platform: arista_eos, field: device_config, sha256: %x, reason: \"...\"}",
		sha256.Sum256(newValue))
	for _, want := range []string{"platform_set " + platform.DefaultSet + " -> 9.0.0\n  platforms.arista_eos.device_config\n",
		"    affects 1 devices, 2 subjects\n", "    gated: add " + entry + " under acknowledge:\n",
		"  generic.strip_cr\n", "    affects 0 devices, 0 subjects\n",
		"    gated: add {platform: generic, field: strip_cr, sha256: ",
		"  port49 policy diff fails on the move until"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q:\n%s", want, out.String())
		}
	}
	acks := "acknowledge:\n"
	for _, m := range regexp.MustCompile(`add (\{.*\}) under acknowledge:`).FindAllStringSubmatch(out.String(), -1) {
		acks += "  - " + strings.Replace(m[1], "...", "set 9.0.0 adds exec accounting", 1) + "\n"
	}
	acked, err := policy.Parse(append(moved, acks...), e)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	upgradeReport(&out, before, acked, now)
	if strings.Count(out.String(), "    gated, acknowledged: set 9.0.0 adds exec accounting\n") != 2 ||
		strings.Contains(out.String(), "policy diff fails") ||
		!strings.Contains(out.String(), "  port49 policy diff on the move also shows the replies it changes\n") {
		t.Fatalf("%s", out.String())
	}
}

// A device_config line or a config check a block writes with a value
// redaction hides is printed redacted by show, export and export --all: their
// output lands in terminals, CI logs and upstream pull requests (spec §5.8;
// task 15 review I2, I3). A set's own lines and checks print as written.
func TestPlatformShowAndExportRedactABlocksSecrets(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	block := "platforms:\n  arista_eos:\n    device_config: [\"aaa authorization exec default group port49 local\", " +
		"\"snmp-server community Hunter2 ro\"]\n" +
		"    config_checks:\n      - {match: '^tacacs-server key=Hunter2', says: 'tacacs-server key Hunter2 and " +
		"\"snmp-server community Hunter2 ro\"'}\n" +
		"  cisco_nxos:\n    device_config: [\"aaa authentication login default group port49 local\"]\n"
	if err := os.WriteFile(pol, append([]byte(block), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"platform", "show", "--policy", pol, "--inventory", inv, "arista_eos"},
		{"platform", "export", "--policy", pol, "--inventory", inv, "arista_eos"},
		{"platform", "export", "--all", "--dir", dir, "--policy", pol, "--inventory", inv}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 0 {
			t.Fatalf("%q: code %d %s", args, code, errb.String())
		}
		text := out.String()
		if args[2] == "--all" {
			text = string(readFile(t, filepath.Join(dir, "arista_eos.yaml"))) +
				string(readFile(t, filepath.Join(dir, "cisco_nxos.yaml")))
		}
		if strings.Contains(text+errb.String(), "Hunter2") || !strings.Contains(text, "snmp-server community «redacted» «redacted»") ||
			!strings.Contains(text, "aaa authorization exec default group port49 local") {
			t.Errorf("%q:\n%s%s", args, text, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "show", "--policy", pol, "--inventory", inv, "cisco_nxos"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "aaa authentication login default group port49 local") {
		t.Fatalf("a set's line prints as written:\n%s%s", out.String(), errb.String())
	}
}

// A block's unreachable rules, its fallback text and note and its class
// patterns are block text like its device_config, and show and export print
// them redacted (final review I2): a class a rule names where a value is
// redacted holds those values, as the blob event reads it (spec §5.8).
func TestPlatformShowAndExportRedactABlocksOtherText(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := strings.Replace(string(readFile(t, pol)), "roles:\n",
		"roles:\n  - {name: snmp, deny: [snmp-server community @bad_comm **]}\n", 1)
	block := "platforms:\n  arista_eos:\n" +
		"    unreachable: {readonly: [\"snmp-server community Hunter2a **\"]}\n" +
		"    fallback: {admin: \"local admin, enable password: Hunter2b\", readonly: \"a local user, password Hunter2c\"}\n" +
		"    entity_classes: {bad_comm: ['^Hunter2d$'], secret_pattern: ['^snmp-server community Hunter2e$']}\n"
	if err := os.WriteFile(pol, []byte(block+raw), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"platform", "show", "--policy", pol, "--inventory", inv, "arista_eos"},
		{"platform", "export", "--policy", pol, "--inventory", inv, "arista_eos"},
		{"platform", "export", "--all", "--dir", dir, "--policy", pol, "--inventory", inv}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 0 {
			t.Fatalf("%q: code %d %s", args, code, errb.String())
		}
		text := out.String()
		if args[2] == "--all" {
			text = string(readFile(t, filepath.Join(dir, "arista_eos.yaml")))
		}
		for _, probe := range []string{"Hunter2a", "Hunter2b", "Hunter2c", "Hunter2d", "Hunter2e"} {
			if strings.Contains(text+errb.String(), probe) {
				t.Errorf("%q prints %s:\n%s%s", args, probe, text, errb.String())
			}
		}
		// The set's own text prints as written; export writes the block's
		// note where the block wrote it, in place of the set's.
		if !strings.Contains(text, "clear counters **") ||
			args[1] == "show" && !strings.Contains(text, "network-admin, of the commands measured") {
			t.Errorf("%q:\n%s", args, text)
		}
	}
}

// A block's check with no secret in it exports as written, regex escapes
// included: pasted back, a mangled match would be a check that matches
// nothing (task 15 re-review 2, R1).
func TestPlatformExportKeepsARegexCheckWhole(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	block := "platforms:\n  arista_eos:\n    config_checks:\n" +
		"      - {match: '^aaa authorization exec default\\s+group \\S+ none$', says: the exec list falls back to none}\n" +
		"      - {match: '^username\\s+\\S+\\s+privilege\\s+\\d+$', says: a local account}\n"
	if err := os.WriteFile(pol, append([]byte(block), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "arista_eos"}, &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	for _, want := range []string{`^aaa authorization exec default\s+group \S+ none$`, `^username\s+\S+\s+privilege\s+\d+$`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}

// An export of a block whose check or line carries a secret holds the
// marker in the value's place; pasted back, it would run a check that
// matches nothing or hold the device to a line nobody wrote, so the load
// refuses it and says to re-enter the value (task 15 re-review 2, R1b).
func TestAPastedBackRedactedValueIsRefused(t *testing.T) {
	for key, block := range map[string]string{
		"platforms.arista_eos.config_checks[0].match": "    config_checks:\n      - {match: '^snmp-server community Hunter2', says: x}\n",
		"platforms.arista_eos.device_config[1]": "    device_config: [\"aaa authorization exec default group port49 local\", " +
			"\"snmp-server community Hunter2 ro\"]\n",
		"platforms.arista_eos.unreachable.readonly holds": "    unreachable: {readonly: [\"snmp-server community Hunter2 **\"]}\n",
		"platforms.arista_eos.fallback.readonly":          "    fallback: {readonly: \"a local user, password Hunter2\"}\n",
		"platforms.arista_eos.fallback.admin":             "    fallback: {admin: \"local admin, password Hunter2\"}\n",
		"platforms.arista_eos.entity_classes.secret_pattern[0]": "    entity_classes: {secret_pattern: " +
			"['^snmp-server community Hunter2$']}\n",
	} {
		pol, inv := policyFixture(t)
		raw := readFile(t, pol)
		if err := os.WriteFile(pol, append([]byte("platforms:\n  arista_eos:\n"+block), raw...), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "arista_eos"}, &out, &errb); code != 0 ||
			!strings.Contains(out.String(), platform.Redacted) {
			t.Fatalf("code %d %s%s", code, out.String(), errb.String())
		}
		if err := os.WriteFile(pol, append(out.Bytes(), raw...), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		code := run([]string{"platform", "show", "--policy", pol, "--inventory", inv, "arista_eos"}, &out, &errb)
		if code != 1 || !strings.Contains(errb.String(), key) || !strings.Contains(errb.String(), "re-enter the value from your policy") {
			t.Errorf("%s: code %d\n%s", key, code, errb.String())
		}
	}
}

// A set move that changes a key a block merges into, here entity_classes,
// prints the block's part of it, and the report goes to CI logs like policy
// diff's: it prints the block's text redacted (final review I3).
func TestTheUpgradeReportNeverPrintsABlockSecret(t *testing.T) {
	pol, inv := policyFixture(t)
	devices, err := admission.LoadFile(inv)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := platform.Set(platform.DefaultSet)
	second, _ := platform.Set(platform.DefaultSet)
	eos := second["arista_eos"]
	eos.EntityClasses = map[string][]string{"management": {"^Management[0-9]+$"}, "loopback": {"^Loopback[0-9]+$"},
		"physical": {"^Ethernet[0-9/.]+$"}}
	second["arista_eos"] = eos
	g, _ := platform.Generic(platform.DefaultSet)
	e := policy.Env{Devices: devices.Devices, Sets: map[string]map[string]platform.Dialect{platform.DefaultSet: first,
		"9.0.0": second}, Generics: map[string]platform.Dialect{platform.DefaultSet: g, "9.0.0": g}}
	raw := append([]byte("platforms:\n  arista_eos:\n    entity_classes: {secret_pattern: ['^snmp-server community Hunter2$']}\n"),
		readFile(t, pol)...)
	before, err := policy.Parse(raw, e)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := policy.SetPlatformSet(raw, "9.0.0")
	if err != nil {
		t.Fatal(err)
	}
	after, err := policy.Parse(moved, e)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	upgradeReport(&out, before, after, time.Now())
	if strings.Contains(out.String(), "Hunter2") || !strings.Contains(out.String(), "platforms.arista_eos.entity_classes") ||
		!strings.Contains(out.String(), "snmp-server community «redacted»") {
		t.Fatalf("%s", out.String())
	}
}

// policy diff and platform upgrade name an adapter key the same way, the
// generic adapter's as generic.<key>: no block writes it, so it is not under
// platforms: (task 13 review M6).
func TestDiffAndUpgradeNameAnAdapterKeyAlike(t *testing.T) {
	for _, tt := range []struct {
		a    policy.AdapterChange
		want string
	}{
		{policy.AdapterChange{Platform: "generic", Field: "strip_cr"}, "generic.strip_cr"},
		{policy.AdapterChange{Platform: "arista_eos", Field: "device_config"}, "platforms.arista_eos.device_config"},
	} {
		if got := adapterKey(tt.a); got != tt.want {
			t.Errorf("%+v: %s, want %s", tt.a, got, tt.want)
		}
	}
}

// A block's unreachable rules the set did not measure are the operator's:
// show prints them apart, as unreachable_note, export writes them back under
// unreachable commented as the operator's, so the file pastes back, and
// export --all leaves them out of the set (task 14 review M7).
func TestAnOperatorsUnreachableRulesExportAsTheOperators(t *testing.T) {
	pol, inv := policyFixture(t)
	raw := readFile(t, pol)
	block := "platforms:\n  arista_eos:\n    unreachable: {readonly: [\"show tech-support **\"]}\n"
	if err := os.WriteFile(pol, append([]byte(block), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	show := func(args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 0 {
			t.Fatalf("%q: code %d %s", args, code, errb.String())
		}
		return out.String()
	}
	if out := show("platform", "show", "--policy", pol, "--inventory", inv, "arista_eos"); !strings.Contains(out,
		"    unreachable_note:\n      readonly:\n        - show tech-support **\n") {
		t.Errorf("show:\n%s", out)
	}
	exported := show("platform", "export", "--policy", pol, "--inventory", inv, "arista_eos")
	if !strings.Contains(exported, "        - show tech-support ** # operator-listed, not measured\n") ||
		strings.Contains(exported, "unreachable_note") {
		t.Errorf("export:\n%s", exported)
	}
	if err := os.WriteFile(pol, append([]byte(exported), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if again := show("platform", "export", "--policy", pol, "--inventory", inv, "arista_eos"); again != exported {
		t.Errorf("pasted back, the export changed:\n%s\nwas\n%s", again, exported)
	}
	dir := t.TempDir()
	show("platform", "export", "--all", "--dir", dir, "--policy", pol, "--inventory", inv)
	if file := string(readFile(t, filepath.Join(dir, "arista_eos.yaml"))); strings.Contains(file, "tech-support") {
		t.Errorf("--all:\n%s", file)
	}
}

// export --classes prints a projected platform's reference configuration,
// its idle-timeout from port49d.yaml; a platform that projects nothing has
// none, and the flag goes with export and a config alone.
func TestPlatformExportClasses(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "port49d.yaml")
	if err := os.WriteFile(cfg, []byte("inventory_file: inventory.yaml\nsession: {max_session_age_default: 8h}\n"),
		0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--set", platformtest.Version, "--classes", "--port49d-config", cfg, "juniper_junos"},
		&out, &errb); code != 1 || !strings.Contains(errb.String(), "projects nothing") {
		t.Fatalf("test set: code %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"platform", "export", "--classes", "--port49d-config", cfg, "juniper_junos"}, &out, &errb); code != 0 ||
		!strings.Contains(errb.String(), "platform set 1.4.0") ||
		!strings.Contains(out.String(), "delete system login class p49-remote\n"+
			"set system login class p49-remote idle-timeout 480\n") ||
		!strings.Contains(out.String(), "set system login user remote class p49-remote\n") {
		t.Fatalf("1.4.0: code %d\n%s%s", code, out.String(), errb.String())
	}
	// Junos answers `unknown command: #` to a comment, so what goes to the device holds none.
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if !strings.HasPrefix(line, "set system ") && !strings.HasPrefix(line, "delete system ") {
			t.Errorf("stdout holds a line Junos doesn't take: %q", line)
		}
	}
	if n := strings.Count(errb.String(), "\n"); n != 1 {
		t.Errorf("the explanation is %d lines, want 1:\n%s", n, errb.String())
	}
	// Each level's template, where the delivery is one, is a replace too.
	if d, _ := platform.DialectFor("juniper_junos"); d.BitDelivery == platform.BitDeliveryLocalUserName &&
		!strings.Contains(out.String(), "delete system login class p49-readonly\n"+
			"set system login class p49-readonly permissions view\n"+
			"set system login class p49-readonly permissions view-configuration\n"+
			"set system login class p49-readonly idle-timeout 480\n") {
		t.Fatalf("templates:\n%s", out.String())
	}
	for _, args := range [][]string{
		{"platform", "show", "--classes", "--port49d-config", cfg, "juniper_junos"},
		{"platform", "export", "--classes", "juniper_junos"},
		{"platform", "export", "--port49d-config", cfg, "juniper_junos"},
		{"platform", "export", "--classes", "--port49d-config", cfg, "--all", "--dir", t.TempDir()},
	} {
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%q: code %d", args, code)
		}
	}
}

// A device_config line redaction changed is never printed as a line `load
// set terminal` applies: loaded, `secret «redacted»` would replace the
// device's TACACS+ secret with the marker and every login would fall to
// local. It prints as a comment, stderr says how many lines need a secret
// written by hand, and the export succeeds (task 13 re-review I4).
func TestExportClassesCommentsARedactedLine(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "port49d.yaml")
	if err := os.WriteFile(cfg, []byte("session: {max_session_age_default: 8h}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := platform.Dialect{CommandProjection: platform.ProjectionJunosRegex, DeviceConfig: []string{
		"set system tacplus-options strict-authorization",
		"set system tacplus-server 10.0.0.1 secret " + platform.Redacted,
		"set system tacplus-server 10.0.0.2 secret-file x",
	}}
	var out, errb bytes.Buffer
	if code := exportClasses(&out, &errb, "port49 platform export", "juniper_junos", d, cfg, adapters{},
		nil, map[int]bool{2: true}); code != 0 {
		t.Fatalf("code %d\n%s", code, errb.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if !strings.HasPrefix(line, "#") && (strings.Contains(line, platform.Redacted) || strings.Contains(line, "10.0.0.")) {
			t.Errorf("loadable: %s", line)
		}
	}
	for _, want := range []string{"\nset system tacplus-options strict-authorization\n",
		"\n# set system tacplus-server 10.0.0.1 secret <set this yourself: redacted>\n",
		"\n# set system tacplus-server 10.0.0.2 secret-file x\n"} {
		if !strings.Contains("\n"+out.String(), want) {
			t.Errorf("want %q in\n%s", want, out.String())
		}
	}
	if !strings.Contains(errb.String(), "2 device_config lines carry a secret") {
		t.Errorf("stderr: %s", errb.String())
	}
}

// Which floor lines redaction changed is read against the unredacted floor.
func TestReferenceDeviceConfigNamesTheRedactedLines(t *testing.T) {
	pol, inv := policyFixture(t)
	block := "platforms:\n  arista_eos:\n    device_config: [\"tacacs-server host 10.0.0.1 key 7 070C285F4D06\"]\n"
	if err := os.WriteFile(pol, append([]byte(block), readFile(t, pol)...), 0o600); err != nil {
		t.Fatal(err)
	}
	files := policyFiles{policy: pol, inventory: inv}
	p, err := files.load()
	if err != nil {
		t.Fatal(err)
	}
	shown, hidden, err := referenceDeviceConfig(p, "arista_eos", p.Redactions(), p.SecretClasses())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(shown, func(l string) bool {
		return strings.HasPrefix(l, "tacacs-server host 10.0.0.1 key ") && !strings.Contains(l, "070C285F4D06")
	})
	if i < 0 || !hidden[i] || len(hidden) != 1 {
		t.Fatalf("%q %v", shown, hidden)
	}
}

// Moving a policy from the older set to the newest turns the Junos projection on, and every key that does so is
// gated: the move is reviewed like any adapter edit (spec §8, §12).
func TestUpgradingToTheProjectedSet(t *testing.T) {
	pol, inv := policyFixture(t)
	if err := os.WriteFile(pol, bytes.Replace(readFile(t, pol), []byte("platform_set: 1.4.0\n"),
		[]byte("platform_set: "+platformtest.Version+"\n"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inv, []byte(strings.Replace(string(readFile(t, inv)), "devices:\n",
		"devices:\n  - {name: srx-01, platform: juniper_junos, addresses: [10.0.0.9]}\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	run([]string{"platform", "upgrade", "--policy", pol, "--inventory", inv, "--to", platform.DefaultSet}, &out, &errb)
	for _, key := range []string{"command_projection", "bits", "bit_delivery", "privilege", "carve_outs"} {
		if !strings.Contains(out.String(), "platforms.juniper_junos."+key+"\n") ||
			!strings.Contains(out.String(), "field: "+key+", sha256:") {
			t.Errorf("%s is not reported gated:\n%s%s", key, out.String(), errb.String())
		}
	}
}

// junosFixture is a policy on the shipped set with one Junos device: noc
// permitted every show command, which renders whatever L9 and L12 measured,
// and for ops a composition the projection cannot carry under any of them,
// the refused shape (spec §8).
func junosFixture(t *testing.T) (pol, inv, cfg string) {
	t.Helper()
	dir := t.TempDir()
	pol, inv, cfg = filepath.Join(dir, "policy.yaml"), filepath.Join(dir, "inventory.yaml"),
		filepath.Join(dir, "port49d.yaml")
	for path, body := range map[string]string{
		pol: `platform_set: 1.4.0
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: read_only, privilege: readonly, permit: ["show **"]}
  - {name: interfaces, privilege: readonly, permit: ["show interfaces **"], deny: ["show interfaces terse"]}
subjects:
  - {name: noc, principal: "user:noc@example.com", username: noc, token_ttl: 60s}
  - {name: ops, principal: "user:ops@example.com", username: ops, token_ttl: 60s}
grants:
  - {subject: noc, scope: all_devices, roles: [read_only]}
  - {subject: ops, scope: all_devices, roles: [interfaces]}
tests:
  - {subject: noc, device: srx-01, privilege: readonly}
`,
		inv: `
devices:
  - {name: srx-01, platform: juniper_junos, addresses: [10.0.0.9]}
key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: k}
`,
		cfg: "inventory_file: inventory.yaml\nsession: {max_session_age_default: 8h}\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return pol, inv, cfg
}

// One subject's composition the projection cannot carry fails policy test
// and policy diff, naming the subject, the device and why, and platform
// upgrade previews it; the other subject keeps its reply (spec §8, "CI MUST
// refuse the policy"; §13 decision 26; plan 5b pre-flight I10).
func TestAProjectionRefusalFailsTheGates(t *testing.T) {
	pol, inv, _ := junosFixture(t)
	var out, errb bytes.Buffer
	code := run([]string{"policy", "test", "--policy", pol, "--inventory", inv}, &out, &errb)
	for _, want := range []string{
		`report: projection_refused: subject "ops" on juniper_junos gets the fail-closed reply (refused_shape): `,
		"; on 1 device: srx-01\n",
		`report: projection: subject "noc" on juniper_junos: narrow shape, bits view view-configuration; ` +
			"deny-commands: everything; allow-commands: show **; the reply is 94 bytes\n",
		"; 0 quarantined, 1 projection refusals\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s%s", want, out.String(), errb.String())
		}
	}
	if code != 1 {
		t.Fatalf("policy test: code %d", code)
	}
	older := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(older, []byte(strings.Replace(string(readFile(t, pol)), "platform_set: "+platform.DefaultSet+"\n",
		"platform_set: "+platformtest.Version+"\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	// The move from the older set projects noc, which the diff prints, and refuses
	// ops, which fails it.
	out.Reset()
	if code := run([]string{"policy", "diff", "--old", older, "--new", pol, "--inventory", inv}, &out, &errb); code != 1 ||
		!strings.Contains(out.String(), `REFUSED: projection_refused: subject "ops" on juniper_junos gets the fail-closed reply (refused_shape)`) ||
		!strings.Contains(out.String(), "projection: noc on srx-01: none -> ") {
		t.Fatalf("policy diff: code %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"platform", "upgrade", "--policy", older, "--inventory", inv, "--to", platform.DefaultSet}, &out,
		&errb); code != 0 || !strings.Contains(out.String(),
		`  projection_refused on `+platform.DefaultSet+`: subject "ops" on juniper_junos gets the fail-closed reply (refused_shape)`) {
		t.Fatalf("platform upgrade: code %d\n%s%s", code, out.String(), errb.String())
	}
}

// check-config holds a Junos device to the reference export --classes
// writes: it needs --port49d-config for the classes' idle-timeout, passes the
// reference itself, fails a template class carrying an allow (I8, M8), and
// fails a management service but the CLI's (branch M; Task 13a).
func TestCheckConfigHoldsAJunosDeviceToTheReference(t *testing.T) {
	pol, inv, cfg := junosFixture(t)
	// The block that drops the entry deny gives the strict services list, as a block with no entry denies does.
	const withBlock = "platforms:\n  juniper_junos:\n    rpc_entry_denies: []\n"
	if err := os.WriteFile(pol, bytes.Replace(readFile(t, pol), []byte("platform_set: 1.4.0\n"),
		[]byte("platform_set: "+platform.DefaultSet+"\n"+withBlock), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	var ref, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "--classes", "--port49d-config", cfg,
		"juniper_junos"}, &ref, &errb); code != 0 {
		t.Fatalf("export: code %d\n%s", code, errb.String())
	}
	var lines []string
	for _, l := range strings.Split(ref.String(), "\n") {
		if strings.HasPrefix(l, "set ") {
			lines = append(lines, l)
		}
	}
	device := filepath.Join(t.TempDir(), "srx-01.set")
	write := func(extra ...string) {
		if err := os.WriteFile(device, []byte(strings.Join(append(append([]string{"set version 23.4R2-S2.1",
			"set system host-name srx-01", "set system services ssh"},
			lines...), extra...), "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	var out bytes.Buffer
	args := []string{"devices", "check-config", "--policy", pol, "--inventory", inv, "--device", "srx-01"}
	if code := run(append(args, device), &out, &errb); code != 2 || !strings.Contains(errb.String(), "pass --port49d-config") {
		t.Fatalf("no --port49d-config: code %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run(append(args, "--port49d-config", cfg, device), &out, &errb); code != 0 {
		t.Fatalf("the reference: code %d\n%s%s", code, out.String(), errb.String())
	}
	write(`set system login class p49-remote allow-commands "^configure"`)
	out.Reset()
	if code := run(append(args, "--port49d-config", cfg, device), &out, &errb); code != 1 ||
		!strings.Contains(out.String(), "TEMPLATE: "+device+":") {
		t.Fatalf("drift: code %d\n%s%s", code, out.String(), errb.String())
	}
	write("set system services netconf ssh")
	out.Reset()
	if code := run(append(args, "--port49d-config", cfg, device), &out, &errb); code != 1 ||
		!strings.Contains(out.String(), "SERVICE: "+device+":") {
		t.Fatalf("netconf: code %d\n%s%s", code, out.String(), errb.String())
	}
	// The finding's second remedy is to take the key out of the block: with it gone, the same capture passes.
	if !strings.Contains(out.String(), "take rpc_entry_denies out of the platforms: block") ||
		strings.Contains(out.String(), "port49 platform upgrade") {
		t.Fatalf("the finding does not give the remedy:\n%s", out.String())
	}
	if err := os.WriteFile(pol, bytes.Replace(readFile(t, pol), []byte(withBlock), nil, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run(append(args, "--port49d-config", cfg, device), &out, &errb); code != 0 {
		t.Fatalf("netconf after the key is out of the block: code %d\n%s%s", code, out.String(), errb.String())
	}
}

// NETCONF does not fail check-config, because the reply closes the entry points; a block that drops the entry
// denies with `[]` sends no entry deny, and check-config holds it to the NETCONF-off allowlist (decision 44 ruling 5; final review F11).
func TestCheckConfigWithoutEntryDenyListForbidsNetconf(t *testing.T) {
	pol, inv, cfg := junosFixture(t)
	body, err := os.ReadFile(pol)
	if err != nil {
		t.Fatal(err)
	}
	pin := func(block string) {
		t.Helper()
		head := "platform_set: " + platform.DefaultSet + "\n" + block
		if err := os.WriteFile(pol, []byte(strings.Replace(string(body), "platform_set: 1.4.0\n", head, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(extra string) (int, string) {
		t.Helper()
		var ref, out, errb bytes.Buffer
		if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "--classes", "--port49d-config", cfg,
			"juniper_junos"}, &ref, &errb); code != 0 {
			t.Fatalf("export: code %d\n%s", code, errb.String())
		}
		lines := []string{"set version 23.4R2-S2.1", "set system host-name srx-01", "set system services ssh", extra}
		for _, l := range strings.Split(ref.String(), "\n") {
			if strings.HasPrefix(l, "set ") {
				lines = append(lines, l)
			}
		}
		device := filepath.Join(t.TempDir(), "srx-01.set")
		if err := os.WriteFile(device, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code := run([]string{"devices", "check-config", "--policy", pol, "--inventory", inv, "--device", "srx-01",
			"--port49d-config", cfg, device}, &out, &errb)
		return code, out.String() + errb.String()
	}
	pin("")
	if code, out := check("set system services netconf ssh"); code != 0 {
		t.Fatalf("with the entry deny, NETCONF on: code %d\n%s", code, out)
	}
	pin("platforms:\n  juniper_junos:\n    rpc_entry_denies: []\n")
	if code, out := check("set system services netconf ssh"); code != 1 || !strings.Contains(out, "SERVICE: ") {
		t.Fatalf("with rpc_entry_denies []: code %d\n%s", code, out)
	}
}

// Under --batch, --port49d-config belongs to the whole run: a projected device reads
// it, a device on a platform that projects nothing ignores it, and a mixed
// fleet passes in one run. A projected device without it is still a usage
// outcome (exit 2).
func TestCheckConfigBatchTakesConfigForAMixedFleet(t *testing.T) {
	pol, inv, cfg := junosFixture(t)
	if err := os.WriteFile(inv, []byte(`
devices:
  - {name: srx-01, platform: juniper_junos, addresses: [10.0.0.9]}
  - {name: leaf-01, platform: arista_eos, addresses: [10.0.0.1]}
key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: k}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	var ref, out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "--classes", "--port49d-config", cfg,
		"juniper_junos"}, &ref, &errb); code != 0 {
		t.Fatalf("export: code %d\n%s", code, errb.String())
	}
	lines := []string{"set version 23.4R2-S2.1", "set system host-name srx-01", "set system services ssh"}
	for _, l := range strings.Split(ref.String(), "\n") {
		if strings.HasPrefix(l, "set ") {
			lines = append(lines, l)
		}
	}
	dir := t.TempDir()
	srx, leaf := filepath.Join(dir, "srx-01.set"), filepath.Join(dir, "leaf-01.cfg")
	if err := os.WriteFile(srx, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leaf, []byte("hostname leaf-01\naaa authorization exec default group port49 local\n"+
		"aaa authorization commands all default group port49 local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"devices", "check-config", "--policy", pol, "--inventory", inv, "--batch"}
	if code := run(append(args, "--port49d-config", cfg, srx, leaf), &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "batch: 2 configurations checked, 0 failed\n") {
		t.Fatalf("mixed: code %d\n%s%s", code, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	if code := run(append(args, srx, leaf), &out, &errb); code != 2 || !strings.Contains(errb.String(), "pass --port49d-config") ||
		!strings.Contains(errb.String(), srx+": on juniper_junos port49 sends") ||
		!strings.Contains(out.String(), "batch: 2 configurations checked, 1 failed\n") {
		t.Fatalf("no --port49d-config: code %d\n%s%s", code, out.String(), errb.String())
	}
	// A path with a format verb in it is named literally, and the platform
	// is not lost to it.
	odd := filepath.Join(dir, "p%s")
	if err := os.Mkdir(odd, 0o700); err != nil {
		t.Fatal(err)
	}
	oddSrx := filepath.Join(odd, "srx-01")
	if err := os.WriteFile(oddSrx, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run(append(args, oddSrx), &out, &errb); code != 2 ||
		!strings.Contains(errb.String(), oddSrx+": on juniper_junos port49 sends") {
		t.Fatalf("verb in path: code %d\n%s%s", code, out.String(), errb.String())
	}
	// An error that leads with the file is not given the file twice.
	grouped := filepath.Join(dir, "g", "srx-01.set")
	if err := os.Mkdir(filepath.Dir(grouped), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grouped, []byte(strings.Join(append(lines, "set groups g1 system services ssh"), "\n")+"\n"),
		0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run(append(args, "--port49d-config", cfg, grouped), &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), grouped+": ") || strings.Contains(errb.String(), grouped+": "+grouped) {
		t.Fatalf("grouped: code %d\n%s%s", code, out.String(), errb.String())
	}
	// Ruling 8: the exit is 2 where any file is a usage outcome, whatever
	// order a finding comes in, and every file is still checked.
	bad := filepath.Join(dir, "leaf-01.txt")
	if err := os.WriteFile(bad, []byte("hostname leaf-01\nusername noc privilege 1 secret 0 y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, files := range [][]string{{bad, srx, leaf}, {srx, bad, leaf}} {
		out.Reset()
		errb.Reset()
		if code := run(append(args, files...), &out, &errb); code != 2 ||
			!strings.Contains(out.String(), "COLLISION: "+bad) ||
			!strings.Contains(out.String(), "batch: 3 configurations checked, 2 failed\n") {
			t.Fatalf("%q: code %d\n%s%s", files, code, out.String(), errb.String())
		}
	}
}

// A move to the newest set reports juniper_junos's deny_reach_bits as a gated adapter change, with the acknowledge
// entry that clears it (decision 48 ruling 2), and previews projection_reach_deny_overflow: a subject whose reply
// would pass 255 bytes with the reach denies stays on the reply without them, and the report says so.
func TestPlatformUpgradeGatesDenyReachBitsAndPreviewsTheOverflow(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.yaml")
	if err := os.WriteFile(inv, []byte("devices:\n  - {name: jx-01, platform: juniper_junos, addresses: [10.0.0.2]}\n"+
		"key_groups:\n  - {match: {cidr: 10.0.0.0/8}, key_ref: k}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(pol, []byte("platform_set: "+platformtest.Version+"\nscopes: [{name: all_devices, match: {}}]\n"+
		"roles: [{name: r, privilege: readonly, permit: [\"show **\"], deny: [\"show security **\", "+
		"\"show route **\", \"show bgp **\", \"show ospf **\"]}]\n"+
		"subjects: [{name: noc, principal: \"user:noc@example.com\", username: noc, token_ttl: 60s}]\n"+
		"grants: [{subject: noc, scope: all_devices, roles: [r]}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "upgrade", "--policy", pol, "--inventory", inv, "--to", platform.DefaultSet}, &out,
		&errb); code != 0 || !strings.Contains(out.String(), "platform_set "+platformtest.Version+" -> "+platform.DefaultSet+"\n") ||
		!strings.Contains(out.String(), "field: deny_reach_bits") ||
		!strings.Contains(out.String(), "  projection_reach_deny_overflow on "+platform.DefaultSet+": subject \"noc\"") {
		t.Fatalf("code %d\n%s%s", code, out.String(), errb.String())
	}
}

// The export's header says each class's age and where it came from.
func TestExportSaysEachClassAge(t *testing.T) {
	pol, inv, cfg := ageFixture(t)
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "--classes", "--port49d-config", cfg,
		"juniper_junos"}, &out, &errb); code != 0 {
		t.Fatalf("code %d\n%s", code, errb.String())
	}
	header := errb.String()
	for _, want := range []string{"p49-remote 1h0m0s (the shortest max_session_age of the roles that land in it)",
		"Every juniper_junos session lands in p49-remote, so this is the shortest max_session_age of any role on any " +
			"juniper_junos device"} {
		if !strings.Contains(header, want) {
			t.Errorf("header lacks %q:\n%s", want, header)
		}
	}
	// Every role never: the class gets no line, and the header says never.
	body, err := os.ReadFile(pol)
	if err != nil {
		t.Fatal(err)
	}
	never := strings.NewReplacer("max_session_age: 1h", "max_session_age: never",
		"max_session_age: 30m", "max_session_age: never",
		`{name: interfaces, privilege: readonly,`, `{name: interfaces, max_session_age: never, privilege: readonly,`)
	if err := os.WriteFile(pol, []byte(never.Replace(string(body))), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"platform", "export", "--policy", pol, "--inventory", inv, "--classes", "--port49d-config", cfg,
		"juniper_junos"}, &out, &errb); code != 0 {
		t.Fatalf("never: code %d\n%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "p49-remote never") || strings.Contains(out.String(), "p49-remote idle-timeout") {
		t.Errorf("never:\n%s%s", errb.String(), out.String())
	}
}

// Without --policy no role was read, so the header says so: every class
// carries the default, check-config holds each to the policy's roles, and
// nothing claims a least ceiling or that no session lands in a class.
func TestExportWithoutAPolicySaysNoPolicyWasRead(t *testing.T) {
	_, _, cfg := ageFixture(t)
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "export", "--classes", "--port49d-config", cfg, "juniper_junos"}, &out, &errb); code != 0 {
		t.Fatalf("code %d\n%s", code, errb.String())
	}
	header := errb.String()
	for _, want := range []string{"No policy was read", "every class carries the default",
		"p49-remote 8h0m0s", "holds each class to the policy's roles", "rerun with --policy"} {
		if !strings.Contains(header, want) {
			t.Errorf("header lacks %q:\n%s", want, header)
		}
	}
	for _, bad := range []string{"the shortest max_session_age of the roles", "no session lands in it"} {
		if strings.Contains(header, bad) {
			t.Errorf("header claims %q with no policy:\n%s", bad, header)
		}
	}
}

// `platform list` ends with the platform sets, newest first, each with its line. With the test set 0.9.0 installed
// there are two: the marks are the newest and, with --policy, the set the policy names, on one line when it is one set.
func TestPlatformListEndsWithThePlatformSets(t *testing.T) {
	setRows := func(out string) []string {
		_, after, ok := strings.Cut(out, "\n\nPLATFORM SET")
		if !ok {
			t.Fatalf("no set table in\n%s", out)
		}
		var rows []string
		for _, ln := range strings.Split(strings.TrimSpace("PLATFORM SET"+after), "\n") {
			rows = append(rows, strings.Join(strings.Fields(ln), " "))
		}
		return rows
	}
	var out, errb bytes.Buffer
	if code := run([]string{"platform", "list"}, &out, &errb); code != 0 {
		t.Fatalf("code %d %s", code, errb.String())
	}
	want := []string{"PLATFORM SET THIS ONE IS WHAT IT CHANGED", "1.4.0 the newest The first set port49 ships.", "0.9.0 — For tests."}
	if got := setRows(out.String()); !slices.Equal(got, want) {
		t.Errorf("without a policy:\n%q\nwant\n%q", got, want)
	}
	pol, inv := policyFixture(t)
	for _, c := range []struct{ pin, old, new string }{
		{platform.DefaultSet, "0.9.0 — For tests.", "1.4.0 the newest, your policy's The first set port49 ships."},
		{platformtest.Version, "0.9.0 your policy's For tests.", "1.4.0 the newest The first set port49 ships."},
	} {
		raw := strings.Replace(string(readFile(t, pol)), "platform_set: "+platform.DefaultSet, "platform_set: "+c.pin, 1)
		raw = strings.Replace(raw, "platform_set: "+platformtest.Version, "platform_set: "+c.pin, 1)
		if err := os.WriteFile(pol, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if code := run([]string{"platform", "list", "--policy", pol, "--inventory", inv}, &out, &errb); code != 0 {
			t.Fatalf("pin %s: code %d %s", c.pin, code, errb.String())
		}
		if got := setRows(out.String()); len(got) < 3 || got[1] != c.new || got[2] != c.old {
			t.Errorf("pin %s: %q", c.pin, got)
		}
		// a policy on an older set is told how to see what moving would change, with its own paths
		cmd := "port49 platform upgrade --policy " + pol + " --inventory " + inv + " --to " + platform.DefaultSet
		if has := strings.Contains(out.String(), "Your policy uses platform set 0.9.0. Nothing changes until you move. To see what would change, run:\n  "+cmd+"\n"); has != (c.pin == platformtest.Version) {
			t.Errorf("pin %s: the upgrade line is %v in\n%s", c.pin, has, out.String())
		}
	}
	out.Reset()
	if code := run([]string{"platform", "list", "--set", platformtest.Version}, &out, &errb); code != 0 {
		t.Fatalf("--set: code %d", code)
	}
	if got := setRows(out.String()); got[2] != "0.9.0 — For tests." || strings.Contains(strings.Join(got, "\n"), "your policy's") {
		t.Errorf("--set marks nothing for itself: %q", got)
	}
}
