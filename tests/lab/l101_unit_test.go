package lab

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/policy"
)

var l101Noon = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// l101Load is the policy of state with the lab's inventory, node srx1 on platform.
func l101Load(t *testing.T, state, platform string) *policy.Policy {
	t.Helper()
	raw, err := os.ReadFile("inventory-lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text, err := l101Inventory(string(raw), "srx1", platform)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(path, []byte(strings.Replace(text, "key_ref: lab_key", "key_ref: k", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := admission.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body, err := l101Policy(state)
	if err != nil {
		t.Fatal(err)
	}
	p, err := bundle.Parse([]byte(body), inv, policy.Env{})
	if err != nil {
		t.Fatalf("%s: %v", state, err)
	}
	return p
}

func l101ReplyOf(t *testing.T, p *policy.Policy, mail, node string) []string {
	t.Helper()
	for _, d := range p.Inventory().Devices {
		if d.Name == node {
			r, err := p.Resolve("user:"+mail, d, l101Noon)
			if err != nil {
				t.Fatal(err)
			}
			return r.Blob.Attributes
		}
	}
	t.Fatalf("no device %s", node)
	return nil
}

// The harness writes the newer set's replies by hand on set 1.0.0. They must
// be the ones the newer set renders, or the run measures something else, and
// the Junos device that was not moved must keep what it had (plan cell B4).
func TestL101HandWrittenRepliesAreTheNewerSets(t *testing.T) {
	old, trial := l101Load(t, l101Old, l101Shipped), l101Load(t, l101TrialPolicy, l101Trial)
	newer := l101Load(t, l101New, l101Shipped)
	for _, mail := range []string{l101AdminMail, l101ROMail} {
		if got, want := l101ReplyOf(t, trial, mail, "srx1"), l101ReplyOf(t, newer, mail, "srx1"); len(got) == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: by hand %q, the newer set %q", mail, got, want)
		}
		if got, want := l101ReplyOf(t, trial, mail, "vsrx1"), l101ReplyOf(t, old, mail, "vsrx1"); !reflect.DeepEqual(got, want) {
			t.Errorf("%s on the device that stays: %q, was %q", mail, got, want)
		}
	}
	if got, want := l101ReplyOf(t, l101Load(t, l101TrialWide, l101Trial), l101ROMail, "srx1"),
		l101ReplyOf(t, l101Load(t, l101NewWide, l101Shipped), l101ROMail, "srx1"); !slices.Equal(got, l101WideReply) || !slices.Equal(got, want) {
		t.Errorf("the reader with **: by hand %q, the newer set %q", got, want)
	}
	if got, want := l101ReplyOf(t, l101Load(t, l101DenyTrial, l101Trial), l101ROMail, "srx1"),
		l101ReplyOf(t, l101Load(t, l101DenyNew, l101Shipped), l101ROMail, "srx1"); !slices.Equal(got, l101DenyReply) || !slices.Equal(got, want) {
		t.Errorf("the reader with a deny: by hand %q, the newer set %q", got, want)
	}
	if got := l101ReplyOf(t, l101Load(t, l101DenyOld, l101Shipped), l101ROMail, "srx1"); len(got) != 0 {
		t.Errorf("the reader with a deny, on the old set: %q", got)
	}
	if got := l101ReplyOf(t, l101Load(t, l101DenyNamed, l101Shipped), l101ROMail, "srx1"); !slices.Equal(got, []string{"local-user-name=" + l101ViewUser}) {
		t.Errorf("the reader with a template user: %q", got)
	}
	if got := l101ReplyOf(t, old, l101AdminMail, "srx1"); !slices.Equal(got, []string{"local-user-name=" + l101Netops}) {
		t.Errorf("admin starts with %q", got)
	}
	l101Load(t, l101Own, l101Homemade) // the trap loads, as it does for an operator
}

// Every step names a policy and device actions that exist, a Like that comes
// before it, and either a prediction or none on purpose.
func TestL101StepsAreWhole(t *testing.T) {
	devs := []string{l101DevStart, l101DevSuper, l101DevClasses, l101DevNoStrict, l101DevExpire, l101DevConfirm1, l101DevWait,
		l101DevRollback, l101DevNoRemote, l101DevRemote, l101DevStrict, l101DevNoNetops, l101DevNetops, l101DevViewUser}
	seen := map[string]bool{}
	for _, s := range append(slices.Clone(l101Move), l101Traps...) {
		if seen[s.ID] {
			t.Errorf("%s is there twice", s.ID)
		}
		if _, err := l101Policy(s.Policy); err != nil {
			t.Errorf("%s: %v", s.ID, err)
		}
		for _, d := range s.Device {
			if !slices.Contains(devs, d) {
				t.Errorf("%s: no device action %q", s.ID, d)
			}
		}
		n := 0
		for _, has := range []bool{s.Like != "", s.Open, s.Admin != "" && s.RO != ""} {
			if has {
				n++
			}
		}
		if strings.Contains(s.What, "the same") {
			t.Errorf("%s: %q points at a step that a run of single steps may not have", s.ID, s.What)
		}
		if n != 1 || s.Like != "" && !seen[s.Like] {
			t.Errorf("%s: %d kinds of prediction, like %q", s.ID, n, s.Like)
		}
		if s.Platform == l101Trial && !slices.Contains([]string{l101TrialPolicy, l101TrialWide, l101DenyTrial}, s.Policy) || s.Platform == l101Homemade && s.Policy != l101Own {
			t.Errorf("%s: platform %s under the policy %s", s.ID, s.Platform, s.Policy)
		}
		seen[s.ID] = true
	}
	// A trap starts from a device state of its own: the first action resets it, or the step continues the one before.
	for _, s := range l101Traps {
		if s.ID != "B3d" && s.ID != "R2" && s.Device[0] != l101DevStart && s.Device[0] != l101DevSuper {
			t.Errorf("%s does not start afresh", s.ID)
		}
	}
}

func TestL101Classes(t *testing.T) {
	const export = "# juniper_junos: reference\nset system tacplus-options strict-authorization\n" +
		"delete system login user remote\nset system login user remote class p49-remote\n"
	got, err := l101Classes(export, true)
	if err != nil || len(got) != 3 {
		t.Fatalf("%q %v", got, err)
	}
	if got, err = l101Classes(export, false); err != nil || len(got) != 2 || strings.Contains(strings.Join(got, " "), "strict") {
		t.Fatalf("without strict: %q %v", got, err)
	}
	for _, bad := range []string{"", "port49 platform export: no\n", strings.Replace(export, "strict", "lax", 1)} {
		if got, err := l101Classes(bad, true); err == nil {
			t.Errorf("%q gave %q", bad, got)
		}
	}
}

func TestL101Cells(t *testing.T) {
	for _, c := range []struct {
		probe     int
		out, want string
	}{
		{0, "Hostname: srx1\r\nModel: vmx\r\nJunos: 23.4R2-S2.1\r\n", l101Ran},
		{0, "                 ^\r\nunknown command.\r\n", l101Denied},
		{0, "l101ro@srx1> ", l101NotObserved},
		{1, "host-name srx1;\r\n", l101Ran},
		{1, "show configuration system host-name | no-more\r\n   ^\r\npermission denied.\r\n", l101Denied},
		{2, "Entering configuration mode\r\n\r\n[edit]\r\n", l101Ran},
		{2, "^\r\nunknown command.\r\n", l101Denied},
		{0, "Dec 19 05:55:55  srx1 mgd[42]: permission denied for x\r\n", l101NotObserved},
	} {
		if got := l101Cell(c.out, l101Probes[c.probe].Runs); got != c.want {
			t.Errorf("%s: %q reads %q, want %q", l101Probes[c.probe].Cmd, c.out, got, c.want)
		}
	}
	// As recorded on vJunos-router (L18): no space before the dashes of the longest name.
	class, perms := l101Authorization("Current user: 'p49l18' login: 'alice01' class 'p49-l18-ops'\r\nPermissions:\r\n" +
		"    configure   -- Can enter configuration mode\r\n    view        -- Can view current values and statistics\r\n" +
		"    view-configuration-- Can view all configuration (not including secrets)\r\nIndividual command authorization:\r\n" +
		"    Allow regular expression: none\r\n")
	if class != "p49-l18-ops" || !slices.Equal(perms, []string{"configure", "view", "view-configuration"}) {
		t.Errorf("class %q, permissions %q", class, perms)
	}
}

func TestL101RightsAndVerdict(t *testing.T) {
	open := func(cells ...string) l101Reading { return l101Reading{Opened: true, Cells: cells} }
	for want, r := range map[string]l101Reading{
		l101Refused: {}, l101All: open(l101Ran, l101Ran, l101Ran), l101View: open(l101Ran, l101Ran, l101Denied),
		l101Nothing: open(l101Denied, l101Denied, l101Denied),
		"`show version` ran, `show configuration system host-name` refused, `configure` not observed": open(l101Ran, l101Denied),
	} {
		if got := l101Rights(r); got != want {
			t.Errorf("%+v reads %q, want %q", r, got, want)
		}
	}
	for want, r := range map[string]l101Reading{
		"not observed: no token":        {Opened: true, Unproved: "no token", Cells: []string{l101Ran, l101Ran, l101Ran}},
		"the device closed the session": {Opened: true, Closed: true},
	} {
		if got := l101Rights(r); got != want {
			t.Errorf("%+v reads %q, want %q", r, got, want)
		}
	}
	// A refusal without port49d's record is never "as expected" (T5 expects one).
	for _, c := range []struct {
		opened, redeemed, asked bool
		want                    string
	}{
		{false, false, false, "**"}, {true, false, true, "**"}, {true, true, false, "**"},
		{false, true, false, ""}, {false, true, true, ""}, {true, true, true, ""},
	} {
		if got := l101Unproved(c.opened, c.redeemed, c.asked); (got != "") != (c.want != "") {
			t.Errorf("%+v: %q", c, got)
		}
	}
	got := map[string][2]string{"B0": {l101All, l101View}}
	if a, r := l101Want(l101Step{Like: "B0"}, got); a != l101All || r != l101View {
		t.Errorf("like B0: %q %q", a, r)
	}
	for _, c := range []struct{ want, got, says string }{
		{l101All, l101All, "as expected"}, {l101All, l101Nothing, "**differs**, expected: " + l101All},
		{"", l101All, "measured, no prediction"}, {l101View, "`configure` " + l101NotObserved, "not observed"},
		{l101NotObserved + ": no token", l101All, "measured, but the step to compare with was not observed"},
	} {
		if v := l101Verdict(c.want, c.got); v != c.says {
			t.Errorf("%q for %q: %q", c.got, c.want, v)
		}
	}
}

func TestL101RollbackAndInventory(t *testing.T) {
	// The old class stays defined when the new ones are loaded, so both are in one file.
	without := "class " + l101OldClass + " {}"
	with := without + "\nclass p49-remote {}"
	for want, shown := range map[int][]string{1: {without}, 2: {with, without}, 0: {with, "error: rollback file not found"}} {
		if got := l101RollbackWithout(shown); got != want {
			t.Errorf("%q: %d, want %d", shown, got, want)
		}
	}
	if _, err := l101Inventory("devices: []", "srx1", l101Trial); err == nil {
		t.Error("an inventory without the node")
	}
	for _, class := range []string{l101OldClass, "super-user"} {
		if !slices.Contains(l101DeviceStart(class), "set system login user remote class "+class) {
			t.Errorf("remote is not put in %s", class)
		}
	}
}

// The stack's policy loads in each state, and the Junos node's reply for
// Oxidized is the one the cell names.
func TestL101OxidizedPolicy(t *testing.T) {
	slice, err := os.ReadFile("slice/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("../../examples/oxidized/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(string(example), "\nroles:\n")
	roles, _, _ := strings.Cut(after, "\nsubjects:")
	const who = "spiffe://port49.lab/host/oxidized-01"
	stack := strings.Replace(string(slice), "roles:\n", "roles:\n"+roles+"\n", 1)
	stack = strings.Replace(stack, "subjects:\n", "subjects:\n  - {name: svc_oxidized, identity: [\""+who+"\"], username: svc-oxidized, token_ttl: 900s}\n", 1)
	stack = strings.Replace(stack, "grants:\n", "grants:\n  - {subject: svc_oxidized, scope: all_devices, roles: [config_backup], max_privilege: admin}\n", 1)
	raw, err := os.ReadFile("inventory-lab.yaml")
	if err != nil {
		t.Fatal(err)
	}
	trial := slices.Clone(l101TrialReply[l101RO])
	trial[2] = l101OxAllow
	for _, c := range []struct {
		state, platform string
		want            []string
	}{{l101Old, l101Shipped, nil}, {l101New, l101Shipped, l101TrialReply[l101RO]}, {l101TrialPolicy, l101Trial, trial}} {
		text, err := l101OxidizedPolicy(stack, c.state, "srx1")
		if err != nil {
			t.Fatal(err)
		}
		inv, err := l101Inventory(string(raw), "srx1", c.platform)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "inventory.yaml")
		if err := os.WriteFile(path, []byte(inv), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := admission.LoadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		p, err := bundle.Parse([]byte(text), loaded, policy.Env{})
		if err != nil {
			t.Fatalf("%s: %v", c.state, err)
		}
		for _, d := range p.Inventory().Devices {
			if d.Name != "srx1" {
				continue
			}
			r, err := p.Resolve(who, d, l101Noon)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.Blob.Attributes, c.want) {
				t.Errorf("%s: %q, want %q", c.state, r.Blob.Attributes, c.want)
			}
		}
	}
	if _, err := l101OxidizedPolicy("scopes: []", l101New, "srx1"); err == nil {
		t.Error("a policy it can't edit")
	}
}

func TestL101OxidizedModel(t *testing.T) {
	const rb = "  cmd :all do |cfg|\n  cmd 'show version' do |cfg|\n    out << cmd('show virtual-chassis') { |cfg| comment cfg }\n" +
		"  cmd 'show configuration | display omit'\n  cfg :ssh do\n    exec true # no shell\n  end\n" +
		"    post_login 'set cli screen-length 0'\n    pre_logout 'exit'\n"
	cmds, exec := l101ModelCommands(rb)
	if !exec || !slices.Equal(cmds, []string{"show version", "show virtual-chassis", "show configuration | display omit", "set cli screen-length 0", "exit"}) {
		t.Errorf("%q, exec %v", cmds, exec)
	}
	got, err := l101ModelNoMore(rb)
	if err != nil || strings.Contains(got, "set cli") || strings.Count(got, " | no-more'") != 3 {
		t.Errorf("%v\n%s", err, got)
	}
	if _, err := l101ModelNoMore("cmd 'show version'"); err == nil {
		t.Error("a model with no set cli")
	}
}

func TestL101BackupFault(t *testing.T) {
	const first = "# Model: vmx {\nversion 23.4R2;\nsystem {\n    host-name srx1;\n    login {\n        class a {\n            x;\n        }\n        user remote {\n            class p49-l101-old;\n        }\n    }\n" +
		"    services {\n        ssh;\n        netconf {\n            ssh;\n        }\n    }\n}\nsnmp {\n    community c;\n    y;\n}\n"
	moved := strings.Replace(first, "class p49-l101-old;", "class p49-remote;", 1)
	const services = "    services {\n        ssh;\n        netconf {\n            ssh;\n        }\n    }\n"
	for _, c := range []struct{ name, cfg, want string }{
		{"only remote's class", moved, ""},
		{"another class in login", strings.Replace(moved, "            x;\n", "", 1), "1 line(s) aren't as in the first backup: another line in `system` is gone"},
		{"a backup from before the step", first, "`remote` still has its old class, so the backup is from before the step"},
		{"a new line", strings.Replace(moved, "    ssh;\n        netconf", "    ssh;\n        new;\n        netconf", 1), ""},
		{"a block inside system", strings.Replace(moved, services, "", 1), "4 line(s) aren't as in the first backup: `system services` is gone, `system services ssh` is gone, " +
			"`system services netconf` is gone, `system services netconf ssh` is gone"},
		{"one line", strings.Replace(moved, "    y;\n", "", 1), "1 line(s) aren't as in the first backup: another line in `snmp` is gone"},
		{"a line that is elsewhere too", strings.Replace(moved, "        ssh;\n        netconf", "        netconf", 1),
			"1 line(s) aren't as in the first backup: `system services ssh` is gone"},
		{"hidden", moved[:strings.Index(moved, "snmp {")] + "snmp { /* ACCESS-DENIED */ };\n",
			"the device hides 1 part(s) as ACCESS-DENIED, 0 in the first backup; 3 line(s) aren't as in the first backup: " +
				"another line in `snmp` is gone, another line in `snmp` is gone, another line in `snmp` is gone"},
		{"cut off", moved[:strings.Index(moved, "    y;")], "it ends inside 1 open block(s); 1 line(s) aren't as in the first backup: another line in `snmp` is gone"},
		{"a pager", moved + "---(more)---\n", "a pager's ---(more)---"},
		{"nothing but comments", "# unknown command.\n", "no host-name line; 14 line(s) aren't as in the first backup: `version` is gone, `system` is gone, " +
			"`system host-name` is gone, `system login` is gone, `system login class` is gone, another line in `system` is gone, `system login user` is gone, " +
			"`system services` is gone, `system services ssh` is gone, `system services netconf` is gone, `system services netconf ssh` is gone, " +
			"another line in `snmp` is gone, and 2 more"},
	} {
		for _, crlf := range []bool{false, true} {
			cfg := c.cfg
			if crlf {
				cfg = strings.ReplaceAll(cfg, "\n", "\r\n")
			}
			if got := l101BackupFault(cfg, first); got != c.want {
				t.Errorf("%s, CRLF %v: %q, want %q", c.name, crlf, got, c.want)
			}
		}
	}
	// The first backup may lack things too. Only what it can't be by itself is a fault.
	denied := first + "chassis { /* ACCESS-DENIED */ };\nx y; ## SECRET-DATA\n"
	if got := l101BackupFault(denied, ""); got != "" {
		t.Errorf("the first backup: %q", got)
	}
	if got := l101BackupFault(first[:strings.Index(first, "    y;")], ""); got == "" {
		t.Error("a first backup that is cut off")
	}
	if got := l101BackupHidden(denied); got != "1 line(s) marked SECRET-DATA, 1 part(s) ACCESS-DENIED" {
		t.Error(got)
	}
}

// A line that changed is named by its statement, with what became of it. No
// value and no name from the device gets into the note.
func TestL101BackupFaultNamesTheLineWithoutItsValue(t *testing.T) {
	const line = "            secret \"$9$ab\"; ## SECRET-DATA\n"
	const first = "system {\n    host-name srx1;\n    login {\n        user remote {\n            class p49-l101-old;\n        }\n    }\n" +
		"    tacplus-server {\n        192.0.2.7 {\n" + line + "            timeout 5;\n        }\n    }\n" +
		"    accounting {\n        destination {\n            tacplus {\n                server {\n                    192.0.2.7 {\n" +
		"                        secret /* SECRET-DATA */; ## SECRET-DATA\n                    }\n                }\n            }\n        }\n    }\n}\n" +
		"snmp {\n    community hush; ## SECRET-DATA\n}\nprotocols {\n    hush;\n}\n"
	moved := strings.Replace(first, "class p49-l101-old;", "class p49-remote;", 1)
	const one = "1 line(s) aren't as in the first backup: "
	const secret = one + "`system tacplus-server * secret` is "
	for _, c := range []struct{ name, from, to, want string }{
		{"as it was", "", "", ""},
		{"gone", line, "", secret + "gone (it was not masked (in Junos's reversible form))"},
		{"masked", "\"$9$ab\";", "/* SECRET-DATA */;", secret + "there in another form (it was not masked (in Junos's reversible form) and is masked)"},
		{"masked, no mark", "\"$9$ab\"; ## SECRET-DATA", "/* SECRET-DATA */;",
			secret + "there in another form (it was not masked (in Junos's reversible form) and is masked and without Junos's mark for a secret)"},
		{"readable", "\"$9$ab\"; ## SECRET-DATA", "hunter;",
			secret + "there in another form (it was not masked (in Junos's reversible form) and is not masked (no hash, 6 characters) and without Junos's mark for a secret)"},
		{"no value", "secret \"$9$ab\"; ## SECRET-DATA", "secret;",
			secret + "there in another form (it was not masked (in Junos's reversible form) and is without a value and without Junos's mark for a secret)"},
		{"it was masked before", "secret /* SECRET-DATA */; ## SECRET-DATA", "", one + "`system accounting destination tacplus server * secret` is gone (it was masked)"},
		{"another value", "timeout 5", "timeout 6", one + "`system tacplus-server * timeout` is there in another form"},
		{"a statement we don't know", "    community hush; ## SECRET-DATA\n", "", one + "another line in `snmp` is gone (it was not masked (no hash, 4 characters))"},
		{"a block we don't know", "    hush;\n", "", one + "another line in `protocols` is gone"},
	} {
		if c.from != "" && !strings.Contains(moved, c.from) {
			t.Fatalf("%s: nothing to change", c.name)
		}
		cfg := strings.Replace(moved, c.from, c.to, 1)
		got := l101BackupFault(cfg, first)
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		for _, never := range []string{"$9$", "hunter", "hush", "192.0.2.7"} {
			if strings.Contains(got+l101BackupSecrets(cfg), never) {
				t.Errorf("%s: the note holds %q", c.name, never)
			}
		}
	}
	if got, want := l101BackupSecrets(first), "`system tacplus-server * secret` not masked (in Junos's reversible form), `system accounting destination tacplus server * secret` masked, "+
		"another line in `snmp` not masked (no hash, 4 characters)"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := l101BackupSecrets("system {\n    host-name x;\n}\n"); got != "none" {
		t.Error(got)
	}
	var b strings.Builder
	for i := range 20 {
		fmt.Fprintf(&b, "a%d;\n", i)
	}
	if got := l101BackupFault(moved, first+b.String()); !strings.HasSuffix(got, ", and 8 more") {
		t.Errorf("a long list: %q", got)
	}
}

func TestL101OxRights(t *testing.T) {
	const said = "Current user: 'remote      ' login: 'svc' class '%s'\nPermissions:\n    view        -- Can view current values and statistics\n" +
		"    view-configuration-- Can view all configuration\n"
	if got := l101OxRights(fmt.Sprintf(said, "p49-remote")); got != "class `p49-remote`, permissions view view-configuration" {
		t.Error(got)
	}
	if got := l101OxRights(fmt.Sprintf(said, "site")); !strings.HasPrefix(got, "class `another`") {
		t.Error(got)
	}
	if got := l101OxRights("error: permission denied"); got != l101NotObserved {
		t.Error(got)
	}
}

// Junos keeps the comments of a configuration. One line of our own start
// configuration begins with "encrypted-password" in a sentence, and a comment
// may hold braces. Neither is a statement.
func TestL101AWordInACommentIsNoSecret(t *testing.T) {
	const cfg = "system {\n    host-name srx1;\n    login {\n        user breakglass {\n            authentication {\n" +
		"                /* It is written as an\n                   encrypted-password at commit; and {\n                   } hush { */\n" +
		"                encrypted-password /* SECRET-DATA */; ## SECRET-DATA\n            }\n        }\n    }\n    /* one line */\n}\n"
	const want = "a comment in `system` with a secret's word in its text (no hash, 9 characters), " +
		"`system login user * authentication encrypted-password` masked"
	if got := l101BackupSecrets(cfg); got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if _, depth := l101Config(cfg); depth != 0 {
		t.Errorf("a brace in a comment counts: depth %d", depth)
	}
	if got := l101BackupSecrets("system {\n    services { /* ACCESS-DENIED */ };\n    x {\n        /* a\n           secret $6$ab$hush; */\n    }\n}\n"); got != "a comment in `system` with a secret's word in its text (a hash)" {
		t.Errorf("a hash in a comment: %q", got)
	}
	// What Junos hides from the account is no comment.
	hidden, _ := l101Config("system {\n    services { /* ACCESS-DENIED */ };\n}\n")
	if got := l101Statement(hidden[1]); got != "another line in `system`" {
		t.Errorf("a hidden block: %s", got)
	}
	// The lab's own file: what it shows as no hash in that block is the comment.
	start, err := os.ReadFile("configs/vjunos-startup.conf")
	if err != nil {
		t.Fatal(err)
	}
	const block = "a comment in `system` with a secret's word in its text (no hash, 9 characters), " +
		"`system login user * authentication encrypted-password` not masked (a hash)"
	if got := l101BackupSecrets(string(start)); strings.Count(got, "a comment in") != 1 || !strings.Contains(got, block) {
		t.Errorf("the start configuration: %s", got)
	}
}

// The lab adds the very line the README gives, in the place it names.
func TestL101WrapperIsTheReadmesLine(t *testing.T) {
	readme, err := os.ReadFile("../../examples/oxidized/README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "\n"+l101ModelLine+"\n") {
		t.Errorf("the README doesn't give the line the lab adds: %s", l101ModelLine)
	}
	script, err := os.ReadFile("../../examples/oxidized/port49-oxidized-run")
	if err != nil {
		t.Fatal(err)
	}
	got, err := l101Wrapper(string(script))
	if err != nil || strings.Replace(got, l101ModelLine+"\n", "", 1) != string(script) {
		t.Errorf("the script isn't the example's with one line more: %v", err)
	}
	if _, err := l101Wrapper("no list"); err == nil {
		t.Error("a script without the list of models")
	}
}

// A device that doesn't run SNMP says so to someone who may ask. Junos words it
// as a warning or as an error.
func TestL101MoreRanWhereSNMPIsOff(t *testing.T) {
	for out, want := range map[string]string{
		"SNMP statistics:\n  Input:\n":                                                 l101Ran,
		"error: the snmp subsystem is not running\n":                                   l101Ran,
		"warning: snmp subsystem not running - not needed by configuration.\n":         l101Ran,
		"warning: dhcp-service subsystem not running - not needed by configuration.\n": l101NotObserved,
		"show snmp statistics\n     ^\nunknown command.\n":                             l101Denied,
	} {
		if got := l101Cell(out, l101More[0].Runs); got != want {
			t.Errorf("%q: %s, want %s", out, got, want)
		}
	}
}

func TestL101Short(t *testing.T) {
	for id, want := range map[string]bool{"B0": true, "W1": true, "T1": true, "B2c": false, "T1s": false, "R2": false} {
		if l101Short(id) != want {
			t.Errorf("%s: %v", id, !want)
		}
	}
}

func TestL101Prompt(t *testing.T) {
	for said, want := range map[string]string{
		"--- JUNOS 23.4R2 ---\r\nl101ro@srx1> ":               "l101ro@srx1",
		"\r\n{master}\r\nl101admin@srx1> ":                    "l101admin@srx1",
		"Broadcast Message from root@srx1 (no tty) > now\r\n": "",
		"l101ro@srx1# ": "", "% ": "", "": "",
	} {
		if got := l101Prompt(said); got != want {
			t.Errorf("%q: %q, want %q", said, got, want)
		}
	}
}

func TestL101CutOff(t *testing.T) {
	cut := l101Try{Reading: l101LoginEnd("ssh: handshake failed: EOF", false), Permitted: true}
	in := l101Reading{Opened: true, Cells: []string{l101Ran, l101Ran, l101Denied}}
	three := []l101Try{cut, cut, cut}
	if why := l101CutOff(three, in); why != "" {
		t.Errorf("a full proof: %s", why)
	}
	for name, why := range map[string]string{
		"two tries":        l101CutOff(three[:2], in),
		"no permit":        l101CutOff([]l101Try{cut, cut, {Reading: cut.Reading}}, in),
		"a timeout":        l101CutOff([]l101Try{cut, {Reading: l101LoginEnd("ssh: handshake failed: read tcp: i/o timeout", false), Permitted: true}, cut}, in),
		"no connection":    l101CutOff([]l101Try{cut, {Reading: l101LoginEnd("dial tcp: connection reset by peer", false), Permitted: true}, cut}, in),
		"a refusal":        l101CutOff([]l101Try{{Reading: l101LoginEnd("ssh: unable to authenticate", false), Permitted: true}, cut, cut}, in),
		"still cut off":    l101CutOff(three, cut.Reading),
		"closed at login":  l101CutOff(three, l101LoginEnd("x", true)),
		"back, not proved": l101CutOff(three, l101Reading{Opened: true, Unproved: "no record"}),
	} {
		if why == "" {
			t.Errorf("%s: proved", name)
		}
	}
}

func TestL101Pick(t *testing.T) {
	pick, err := l101Pick("T2, T2s T1w")
	if err != nil || !pick("B0") || !pick("T2") || !pick("T1w") || pick("T1") || pick("B1") {
		t.Errorf("%v", err)
	}
	if got := l101StepsSlug("T2, T2s T1w"); got != "-steps-T2-T2s-T1w" {
		t.Error(got)
	}
	for _, bad := range []string{"", "T9", "B3", "B3d", "R2", "T2 R2"} {
		if _, err := l101Pick(bad); err == nil {
			t.Errorf("%q is taken", bad)
		}
	}
}

func TestL101TriesSay(t *testing.T) {
	cut := l101Try{Reading: l101LoginEnd("ssh: handshake failed: EOF", false), Permitted: true}
	no := l101Try{Reading: l101LoginEnd("ssh: unable to authenticate", false), Permitted: true}
	for _, c := range []struct {
		tries []l101Try
		want  string
		alike bool
	}{
		{[]l101Try{no, no, no}, l101Refused, true},
		{[]l101Try{cut, cut, cut}, "cut off", true},
		{[]l101Try{cut, no, cut}, "not observed, the logins ended differently: cut off; login refused; cut off", false},
		{[]l101Try{no, no}, "not observed, the logins ended differently: login refused; login refused", false},
		{[]l101Try{no, {Reading: no.Reading}, no}, "not observed, the logins ended differently: login refused; login refused (no permit from port49d); login refused", false},
	} {
		if got, alike := l101TriesSay(c.tries); got != c.want || alike != c.alike {
			t.Errorf("%q, alike %v, want %q", got, alike, c.want)
		}
	}
}

func TestL101DeviceMasks(t *testing.T) {
	got, withheld := l101Device([]string{
		`encrypted "$9$a./-"; y`, `"$6$salt$hash/x."`, `$1$a$b z`, `$sha1$1$s$h`, "sshd[42]: no such user", "  ",
		"mgd[1]: UI_CMDLINE_READ_LINE: User 'x', command 'set y z'", "x: ran Command 'set y'",
	}, func(s string) string { return s })
	want := []string{`encrypted "<HASH> y`, `"<HASH>`, `<HASH> z`, `<HASH>`, "sshd[42]: no such user"}
	if !slices.Equal(got, want) || withheld != 2 {
		t.Errorf("%q, %d withheld\nwant %q, 2", got, withheld, want)
	}
}

// The checks of a backup see lines, whichever form the answer has.
func TestOxidizedTextIsTheLinesOfTheBackup(t *testing.T) {
	const cfg = "# Model: vmx\nsystem {\n    host-name srx1;\n}\n"
	for form, v := range map[string]any{"a list of lines": strings.SplitAfter(cfg, "\n"), "one string": cfg} {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		got, said, err := oxidizedText(body)
		if err != nil || got != cfg || said != form {
			t.Fatalf("%s: %q, %q, %v", form, got, said, err)
		}
		if f := l101BackupFault(got, ""); f != "" {
			t.Errorf("%s: a whole backup has a fault: %s", form, f)
		}
	}
	for _, bad := range []string{cfg, `{"system":1}`, `[1]`, `[]`, `""`, `null`, ""} {
		if got, _, err := oxidizedText([]byte(bad)); err == nil || got != "" || strings.Contains(err.Error(), "system") {
			t.Errorf("%q was read as %q, %v", bad, got, err)
		}
	}
}

func TestL101OutlineNamesBlocksAndNothingElse(t *testing.T) {
	for cfg, want := range map[string]string{
		"# a\n# b\nversion 23.4R2;\nsystem {\n    host-name srx1;\n    login {\n        x;\n    }\n}\nsnmp {\r\n    y;\r\n}\n": "comments 2, version 1, system 6, snmp 3",
		`["system {\n","    host-name srx1;\n"]`: "other 1",
		"":                                       "no lines",
	} {
		if got := l101Outline(cfg); got != want {
			t.Errorf("%q: %q, want %q", cfg, got, want)
		}
	}
}

// Every command the harness types for a reading only shows something, but for configure, which is left without a commit.
func TestL101MoreOnlyShows(t *testing.T) {
	for _, p := range l101More {
		if !strings.HasPrefix(p.Cmd, "show ") {
			t.Errorf("%q could change something on the device", p.Cmd)
		}
	}
}

func TestL101CompareSaysWhatItDidNotSee(t *testing.T) {
	whole := func(conf, snmp string) l101Reading {
		return l101Reading{Opened: true, Cells: []string{l101Ran, l101Ran, conf}, More: []string{snmp}}
	}
	small := whole(l101Denied, l101Ran)
	for want, now := range map[string]l101Reading{
		"gained nothing; lost nothing":                                           small,
		"gained `configure`; lost `show snmp statistics`":                        whole(l101Ran, l101Denied),
		"gained `configure`; lost nothing; not observed: `show snmp statistics`": whole(l101Ran, l101NotObserved),
		"not compared, because one of the two logins has no whole reading":       {Opened: true, Cells: small.Cells},
	} {
		if got := l101Compare(small, now); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestL101MaskedDropsThePager(t *testing.T) {
	got := l101Masked([]string{"a", "---(more 95%)---", "---(more)---      b", "c (more)"}, func(s string) string { return s })
	if !slices.Equal(got, []string{"a", "      b", "c (more)"}) {
		t.Errorf("%q", got)
	}
}
