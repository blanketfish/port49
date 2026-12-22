package deviceaaa

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

const labKey = "lab-only-key-0123456789"

// platforms lists every reference file: platform, transport and the file's extension.
var platforms = []struct{ name, transport, ext string }{
	{"arista_eos", "tcp", ".cfg"}, {"arista_eos", "tls", ".cfg"},
	{"cisco_iosxe", "tcp", ".cfg"}, {"cisco_iosxe", "tls", ".cfg"},
	{"cisco_nxos", "tcp", ".cfg"}, {"cisco_nxos", "tls", ".cfg"},
	{"juniper_junos", "tcp", ".set"}, {"juniper_junos", "tls", ".set"},
	{"cisco_iosxr", "tcp", ".cfg"}, {"cisco_iosxr", "tls", ".cfg"},
	{"nokia_srlinux", "tcp", ".cli"},
}

func labValues() Values {
	return Values{
		Servers:         []string{"172.100.100.1", "172.100.100.2"},
		SourceInterface: "Loopback0",
		SourceAddress:   "172.100.100.250",
		MgmtVRF:         "management",
		BreakGlass:      "breakglass",
		TLSPort:         300,
		ServerName:      "tacacs.lab.example",
		CertID:          "port49-device",
	}
}

func path(name, transport, ext string) string {
	f := name + ext
	if transport == "tls" {
		f = name + "-tls" + ext
	}
	return filepath.Join("..", "..", "deploy", "device-aaa", f)
}

func raw(t *testing.T, name, transport, ext string) string {
	t.Helper()
	b, err := os.ReadFile(path(name, transport, ext))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func isComment(l string) bool {
	l = strings.TrimSpace(l)
	return l == "" || strings.HasPrefix(l, "!") || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "/*")
}

// commands is a file's lines with comments and blanks removed.
func commands(t *testing.T, name, transport, ext string) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(raw(t, name, transport, ext), "\n") {
		if !isComment(l) {
			out = append(out, l)
		}
	}
	return out
}

func each(t *testing.T, fn func(t *testing.T, name, transport, ext string)) {
	t.Helper()
	for _, p := range platforms {
		t.Run(p.name+"/"+p.transport, func(t *testing.T) { fn(t, p.name, p.transport, p.ext) })
	}
}

func TestEveryReferenceRenders(t *testing.T) {
	each(t, func(t *testing.T, name, transport, _ string) {
		lines, err := Render(name, transport, labValues(), labKey)
		if err != nil {
			t.Fatal(err)
		}
		if len(lines) == 0 {
			t.Fatal("rendered nothing")
		}
		for _, l := range lines {
			if strings.ContainsAny(l, "<>") {
				t.Errorf("placeholder left in %q", l)
			}
		}
	})
}

func TestRenderRefusesWhatItCannotFill(t *testing.T) {
	v := labValues()
	v.SourceInterface = ""
	if _, err := Render("cisco_iosxe", "tcp", v, labKey); err == nil {
		t.Error("an empty source interface rendered")
	}
	v = labValues()
	v.Port = 6049
	if _, err := Render("cisco_iosxe", "tcp", v, labKey); err == nil {
		t.Error("a non-default plain port rendered; the references use 49")
	}
	if _, err := Render("nokia_srlinux", "tls", labValues(), labKey); err == nil {
		t.Error("SR Linux has no TLS reference")
	}
	if _, err := Render("cisco_iosxe", "tcp", labValues(), ""); err == nil {
		t.Error("an empty key rendered")
	}
}

func TestRenderNeverReturnsTheKeyInAnError(t *testing.T) {
	v := labValues()
	v.SourceInterface = ""
	_, err := Render("cisco_iosxe", "tcp", v, labKey)
	if err == nil || strings.Contains(err.Error(), labKey) {
		t.Fatalf("err = %v", err)
	}
}

var placeholder = regexp.MustCompile(`<[A-Z0-9_]+>`)

func TestOnlyClosedPlaceholders(t *testing.T) {
	want := []string{"<PORT49_1>", "<PORT49_2>", "<KEY>", "<SOURCE_INTERFACE>", "<SOURCE_ADDRESS>", "<MGMT_VRF>",
		"<BREAKGLASS_USER>", "<TLS_PORT>", "<SERVER_NAME>", "<CERT_ID>"}
	got := Placeholders()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("Placeholders() = %v", got)
	}
	each(t, func(t *testing.T, name, transport, ext string) {
		for _, m := range placeholder.FindAllString(raw(t, name, transport, ext), -1) {
			if !slices.Contains(want, m) {
				t.Errorf("%s is not a placeholder", m)
			}
		}
	})
}

var secretForms = []*regexp.Regexp{
	regexp.MustCompile(`\$aes1\$`), regexp.MustCompile(`\$9\$`), regexp.MustCompile(`\$[156]\$`),
	regexp.MustCompile(`(?i)\b(key|secret|secret-key|password|encrypted-password)\s+7\s`),
}

var secretValue = regexp.MustCompile(`(?i)\b(?:key|secret|secret-key|password|encrypted-password)\s+(?:0\s+)?(\S+)`)

// literalSecret reports a key, secret or password word followed by anything but the <KEY> placeholder
// (after an optional cleartext type digit 0).
func literalSecret(l string) bool {
	if strings.HasPrefix(strings.TrimSpace(l), "certificate ") { // EOS: a file name, not a secret
		return false
	}
	l = strings.NewReplacer("<KEY>", "@K@", `"`, "").Replace(l)
	for _, m := range secretValue.FindAllStringSubmatch(l, -1) {
		if m[1] != "@K@" {
			return true
		}
	}
	return false
}

func TestNoReferenceCarriesAKey(t *testing.T) {
	each(t, func(t *testing.T, name, transport, ext string) {
		for _, l := range commands(t, name, transport, ext) {
			if literalSecret(l) {
				t.Errorf("%q holds a literal secret", l)
			}
			for _, re := range secretForms {
				if re.MatchString(l) {
					t.Errorf("%q looks like a literal secret", l)
				}
			}
		}
	})
	// The key is on every plain server and appears as <KEY> alone; an RFC 9887 server carries none.
	each(t, func(t *testing.T, name, transport, ext string) {
		has := strings.Contains(raw(t, name, transport, ext), "<KEY>")
		if has == (transport == "tls") {
			t.Errorf("<KEY> present = %v on a %s reference", has, transport)
		}
	})
}

func joined(t *testing.T, name, transport, ext string) string {
	return strings.Join(commands(t, name, transport, ext), "\n")
}

func TestNoReferenceFallsThroughOnAReject(t *testing.T) {
	each(t, func(t *testing.T, name, transport, ext string) {
		for _, l := range commands(t, name, transport, ext) {
			l = strings.TrimSpace(l)
			switch name {
			case "juniper_junos":
				if strings.Contains(l, "authentication-order") && l != "set system authentication-order tacplus" &&
					l != "delete system authentication-order" {
					t.Errorf("Junos authentication-order must be tacplus alone: %q", l)
				}
			case "cisco_iosxe", "cisco_nxos", "cisco_iosxr", "arista_eos":
				if strings.HasPrefix(l, "aaa ") &&
					(strings.HasSuffix(l, " none") || strings.Contains(l, " if-authenticated")) {
					t.Errorf("method list falls through: %q", l)
				}
			}
			if name == "cisco_nxos" && strings.Contains(l, "deadtime") {
				t.Errorf("NX-OS deadtime locks token logins out (L4): %q", l)
			}
		}
		all := joined(t, name, transport, ext)
		if name == "juniper_junos" && !strings.Contains(all, "set system authentication-order tacplus\n") &&
			!strings.HasSuffix(all, "set system authentication-order tacplus") {
			t.Error("Junos sets no authentication-order tacplus")
		}
		if name == "nokia_srlinux" && !strings.Contains(all, "exit-on-reject true") {
			t.Error("SR Linux without exit-on-reject true")
		}
	})
}

func TestEveryReferenceNamesTwoServers(t *testing.T) {
	each(t, func(t *testing.T, name, transport, ext string) {
		all := joined(t, name, transport, ext)
		for _, p := range []string{"<PORT49_1>", "<PORT49_2>"} {
			if !strings.Contains(all, p) {
				t.Errorf("no %s", p)
			}
		}
	})
	// L73: IOS XE cannot share one address between two tacacs server objects.
	all := joined(t, "cisco_iosxe", "tls", ".cfg")
	if n := strings.Count(all, "address ipv4 <PORT49_1>"); n != 1 {
		t.Errorf("IOS XE TLS: %d objects at <PORT49_1>, want 1", n)
	}
	if n := strings.Count(all, "address ipv4 <PORT49_2>"); n != 1 {
		t.Errorf("IOS XE TLS: %d objects at <PORT49_2>, want 1", n)
	}
}

func TestEveryReferencePinsItsSource(t *testing.T) {
	need := map[string][]string{
		"arista_eos":    {"<SOURCE_INTERFACE>", "<MGMT_VRF>"},
		"cisco_iosxe":   {"<SOURCE_INTERFACE>", "<MGMT_VRF>"},
		"cisco_nxos":    {"<SOURCE_INTERFACE>", "<MGMT_VRF>"},
		"cisco_iosxr":   {"<SOURCE_INTERFACE>", "<MGMT_VRF>"},
		"juniper_junos": {"<SOURCE_ADDRESS>", "<MGMT_VRF>"},
		"nokia_srlinux": {"<SOURCE_ADDRESS>", "<MGMT_VRF>"},
	}
	each(t, func(t *testing.T, name, transport, ext string) {
		all := joined(t, name, transport, ext)
		for _, p := range need[name] {
			if !strings.Contains(all, p) {
				t.Errorf("no %s", p)
			}
		}
	})
	// Junos pins it per server.
	for _, tr := range []string{"tcp", "tls"} {
		all := joined(t, "juniper_junos", tr, ".set")
		for _, s := range []string{"<PORT49_1>", "<PORT49_2>"} {
			if !strings.Contains(all, "tacplus-server "+s+" source-address <SOURCE_ADDRESS>") {
				t.Errorf("Junos %s: %s has no source-address", tr, s)
			}
		}
	}
	if !strings.Contains(joined(t, "arista_eos", "tcp", ".cfg"), "ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>") {
		t.Error("EOS pins no source interface")
	}
}

func TestTLSReferencesFollowL73(t *testing.T) {
	junos := joined(t, "juniper_junos", "tls", ".set")
	for _, s := range []string{"<PORT49_1>", "<PORT49_2>"} {
		for _, l := range []string{"tacplus-server " + s + " port <TLS_PORT>",
			"tacplus-server " + s + " tls mutual-authentication certificate-id <CERT_ID>"} {
			if !strings.Contains(junos, l) {
				t.Errorf("Junos TLS lacks %q", l)
			}
		}
	}
	nx := raw(t, "cisco_nxos", "tls", ".cfg")
	if !strings.Contains(nx, "port <TLS_PORT>") || !strings.Contains(strings.ToLower(nx), "rsa") {
		t.Error("NX-OS TLS lacks its port or an RSA key in its enrolment comment")
	}
	if !strings.Contains(joined(t, "arista_eos", "tls", ".cfg"), "port <TLS_PORT>") {
		t.Error("EOS TLS lacks its port")
	}
	for _, n := range []string{"cisco_iosxe", "cisco_iosxr", "arista_eos", "cisco_nxos"} {
		if !strings.Contains(joined(t, n, "tls", ".cfg"), "<TLS_PORT>") {
			t.Errorf("%s TLS lacks its port", n)
		}
	}
	each(t, func(t *testing.T, name, transport, ext string) {
		if transport != "tls" {
			return
		}
		all := joined(t, name, transport, ext)
		if !strings.Contains(all, "single-connection") {
			t.Error("no single-connection")
		}
		// No non-TLS server for the same host: a plain server needs a shared key, and the key check above
		// proves no TLS reference holds one. A TLS server never carries a key line either.
		for _, l := range commands(t, name, transport, ext) {
			l = strings.TrimSpace(l)
			if strings.Contains(l, "<KEY>") || strings.Contains(l, "secret") {
				t.Errorf("a TLS reference carries a shared key: %q", l)
			}
		}
	})
}

func TestTheSRLinuxReferenceFollowsL76(t *testing.T) {
	all := joined(t, "nokia_srlinux", "tcp", ".cli")
	if !strings.Contains(all, "priv-lvl-authorization true") {
		t.Error("no priv-lvl-authorization true")
	}
	for _, role := range []string{"p49-read", "p49-admin"} {
		m := regexp.MustCompile(`(?s)role ` + role + ` \{\s*services \[ cli \]\s*tacacs \{`).MatchString(all)
		if !m {
			t.Errorf("role %s lacks services [ cli ] before its tacacs block", role)
		}
	}
	m := regexp.MustCompile(`(?s)authentication-method \[\s*port49\s+local\s*\]`)
	if !m.MatchString(all) {
		t.Error("authentication-method is not port49 then local")
	}
	if !regexp.MustCompile(`(?s)user <BREAKGLASS_USER> \{\s*role \[\s*p49-admin\s*\]`).MatchString(all) {
		t.Error("break-glass is not mapped to p49-admin")
	}
}

func TestTheEOSTLSGroupMembersNameTLSAndThePort(t *testing.T) {
	n := 0
	for _, l := range commands(t, "arista_eos", "tls", ".cfg") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "server ") {
			n++
			if !regexp.MustCompile(`^server <PORT49_[12]> tls .*port <TLS_PORT>$`).MatchString(l) {
				t.Errorf("EOS TLS member %q lacks tls port (L73: a bare member is plain port 49)", l)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d EOS TLS members, want 2", n)
	}
	// The hosts take tls straight after the address, the order the L73 help showed.
	for _, l := range commands(t, "arista_eos", "tls", ".cfg") {
		if strings.HasPrefix(l, "tacacs-server host ") && !regexp.MustCompile(`^tacacs-server host <PORT49_[12]> tls `).MatchString(l) {
			t.Errorf("EOS TLS host %q: tls must follow the address", l)
		}
	}
}

func TestTheNXOSTLSReferenceTurnsTLSOn(t *testing.T) {
	if !slices.Contains(commands(t, "cisco_nxos", "tls", ".cfg"), "tacacs-server secure tls") {
		t.Error("no tacacs-server secure tls (L73 typed it; without it NX-OS speaks plain TACACS+)")
	}
}

func TestTheIOSXETLSReferenceNamesAServerTrustpoint(t *testing.T) {
	all := joined(t, "cisco_iosxe", "tls", ".cfg")
	if n := strings.Count(all, " tls trustpoint server port49-root"); n != 2 {
		t.Errorf("%d server trustpoints, want one per object", n)
	}
	if !strings.Contains(all, "crypto pki trustpoint port49-root") {
		t.Error("the root trustpoint is not defined")
	}
	if !strings.Contains(all, " chain-validation continue port49-root") {
		t.Error("the device trustpoint is not linked to the root (L73: chain-validation continue)")
	}
	if strings.Contains(all, "timeout") {
		t.Error("a TLS object carries a timeout the lab never ran")
	}
	if strings.Contains(joined(t, "cisco_nxos", "tls", ".cfg"), "server-trustpoint") {
		t.Error("NX-OS 10.6(2)F offered no server-trustpoint keyword")
	}
}

func TestTheXRTLSReferenceKeepsTheRootOnItsOwnTrustpoint(t *testing.T) {
	all := joined(t, "cisco_iosxr", "tls", ".cfg")
	if !strings.Contains(all, "crypto ca trustpoint port49-root") {
		t.Error("no separate root trustpoint (L73 authenticated the root apart from the intermediate)")
	}
}

// The enable list ends at `group port49` (spec §5.6, L96): a local method after it lets a port49 user who knows
// the device's enable secret reach privileged mode, without port49's checks, while port49d answers ERROR.
func TestNoReferenceFallsBackOnEnable(t *testing.T) {
	const want = "aaa authentication enable default group port49"
	each(t, func(t *testing.T, name, transport, ext string) {
		n := 0
		for _, l := range commands(t, name, transport, ext) {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "aaa authentication enable default") {
				n++
				if l != want {
					t.Errorf("the enable list is %q, want %q", l, want)
				}
			}
		}
		if (name == "arista_eos" || name == "cisco_iosxe") && n != 1 {
			t.Errorf("%d default enable lines, want 1", n)
		}
	})
}

// A reference file is what an operator pastes, so port49's own configuration check must find nothing in it.
// The check reads a running configuration, which has no comments: the rendered commands are fed to it.
func TestReferencesPassTheirOwnConfigChecks(t *testing.T) {
	sets := platform.Sets()
	set, ok := platform.Set(sets[len(sets)-1])
	if !ok {
		t.Fatal("no newest platform set")
	}
	checked := 0
	each(t, func(t *testing.T, name, transport, ext string) {
		d, ok := set[name]
		if !ok {
			t.Skipf("%s has no adapter in set %s", name, sets[len(sets)-1])
		}
		lines, err := Render(name, transport, labValues(), labKey)
		if err != nil {
			t.Fatal(err)
		}
		if name == "cisco_iosxe" {
			// The file has the operator set the enable secret by hand, so it holds none. Until they do, the check says
			// so, and that is the only thing it says.
			_, findings, err := d.ReadConfig([]byte(strings.Join(lines, "\n") + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 1 || !findings[0].Absent || findings[0].Text != "aaa authentication enable default group port49" {
				t.Errorf("with no enable secret: want one finding, on the enable line: %+v", findings)
			}
			lines = append([]string{"enable secret 9 made-up"}, lines...)
		}
		if name == "cisco_iosxe" {
			// A router is fine with the console's own lists turned on, and with them off as the file ships.
			on := []byte(strings.Join(iosxeWithConsoleLists(t, lines), "\n") + "\n")
			if _, findings, err := d.ReadConfig(on); err != nil || len(findings) != 0 {
				t.Errorf("with the console's own lists on: %v %+v", err, findings)
			}
			if missing, err := platform.Missing(on, d.DeviceConfig); err != nil || len(missing) != 0 {
				t.Errorf("with the console's own lists on, required lines are missing: %v %q", err, missing)
			}
		}
		cfg := []byte(strings.Join(lines, "\n") + "\n")
		_, findings, err := d.ReadConfig(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range findings {
			t.Errorf("line %d %q: %s", f.Line, f.Text, f.Says)
		}
		// The lines the adapter says a device must carry. A projected platform (Junos) gets its required lines
		// from `port49 platform export --classes`, a file of its own, so its AAA reference is not held to them.
		if !d.Projected() {
			missing, err := platform.Missing(cfg, d.DeviceConfig)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range missing {
				t.Errorf("the reference lacks the required line %q", l)
			}
		}
		checked++
	})
	if checked < 4 {
		t.Errorf("only %d reference files were checked", checked)
	}
}

// What was measured over TLS is said in the TLS files: neither the order nor the steps were. The order itself is held by
// TestTheFilesAreTheMeasuredLinesInTheMeasuredOrder.
func TestTheTLSFilesSayTheirOrderWasNotMeasured(t *testing.T) {
	for _, name := range []string{"arista_eos", "cisco_iosxe"} {
		if !strings.Contains(flat(raw(t, name, "tls", ".cfg")), "This order was measured over plain TCP only") {
			t.Errorf("%s: the TLS file doesn't say that its order was measured over plain TCP only", name)
		}
	}
}

// Getting a certificate means waiting for a CA, and on IOS XE a pause after `aaa new-model` leaves the console open. So the
// certificate is a step before the paste, and the trustpoints it needs are the first lines, a paste of their own.
func TestTheTLSFilesTakeTheCertificateFirst(t *testing.T) {
	for name, step := range map[string]string{"arista_eos": "security pki certificate generate signing-request", "cisco_iosxe": "crypto pki enroll <CERT_ID>"} {
		body := raw(t, name, "tls", ".cfg")
		cert, paste := strings.Index(body, step), strings.Index(body, "doesn't use port49 yet:")
		if cert < 0 || cert > paste {
			t.Errorf("%s: the certificate isn't a step before the paste", name)
		}
	}
	cmds := commands(t, "cisco_iosxe", "tls", ".cfg")
	for i, c := range cmds[:slices.Index(cmds, "aaa new-model")] {
		if !strings.HasPrefix(c, " ") && !strings.HasPrefix(c, "crypto pki trustpoint ") {
			t.Errorf("line %d, %q, is in the first paste", i+1, c)
		}
	}
	if n := strings.Count(joined(t, "cisco_iosxe", "tls", ".cfg")[:strings.Index(joined(t, "cisco_iosxe", "tls", ".cfg"), "aaa new-model")], "crypto pki trustpoint "); n != 2 {
		t.Errorf("%d trustpoints in the first paste, want 2", n)
	}
}

// The secret comes before any aaa line: with none, `enable` on the console asks for nothing until the enable line is in.
func TestTheIOSXEFileSaysWhatToExpect(t *testing.T) {
	const enable = "aaa authentication enable default group port49"
	for _, transport := range []string{"tcp", "tls"} {
		body := raw(t, "cisco_iosxe", transport, ".cfg")
		secret, first := strings.Index(body, "\n!        enable secret ...\n"), strings.Index(body, "\naaa ")
		if secret < 0 || first < 0 || secret > first {
			t.Errorf("%s: the comment that sets an enable secret (a placeholder) must come before any aaa line", transport)
		}
		for _, c := range commands(t, "cisco_iosxe", transport, ".cfg") {
			if strings.HasPrefix(strings.TrimSpace(c), "enable ") {
				t.Errorf("%s: the file sets an enable secret itself", transport)
			}
		}
		text := flat(body)
		if !slices.Contains(commands(t, "cisco_iosxe", transport, ".cfg"), enable) {
			t.Errorf("%s: the file lacks %q", transport, enable)
		}
		for _, w := range []string{"four times", "Keep pasting", "With `aaa new-model` on and no `aaa authentication enable` line",
			"right after `aaa new-model` the console asks for nothing", "until the default login list is in"} {
			if !strings.Contains(text, w) {
				t.Errorf("%s: the comments lack %q", transport, w)
			}
		}
	}
}

// iosxeConsoleLists are the console's own lists, as L96 measured them (candidate B) and L98 pasted them: in the files they are
// commented out, in this order, right ahead of `aaa authorization console`.
var iosxeConsoleLists = []string{
	"aaa authentication login CONSOLE local",
	"aaa authorization exec CONSOLE local",
	"aaa authorization commands 1 CONSOLE local",
	"aaa authorization commands 7 CONSOLE local",
	"aaa authorization commands 15 CONSOLE local",
	"line con 0",
	" login authentication CONSOLE",
	" authorization exec CONSOLE",
	" authorization commands 1 CONSOLE",
	" authorization commands 7 CONSOLE",
	" authorization commands 15 CONSOLE",
	"exit",
}

// iosxeConsoleListsOff is how to turn them off again: the console lines of the list that takes port49 off a router
// (iosxeTakeOff, which TestL98BackOut typed), in its order, without `no aaa authorization console`, which the files keep.
var iosxeConsoleListsOff = []string{
	"line con 0",
	" no authorization commands 15 CONSOLE",
	" no authorization commands 7 CONSOLE",
	" no authorization commands 1 CONSOLE",
	" no authorization exec CONSOLE",
	" no login authentication CONSOLE",
	"exit",
	"no aaa authorization commands 15 CONSOLE local",
	"no aaa authorization commands 7 CONSOLE local",
	"no aaa authorization commands 1 CONSOLE local",
	"no aaa authorization exec CONSOLE local",
	"no aaa authentication login CONSOLE local",
}

// iosxeWithConsoleLists is a file's commands with the console's own lists turned on, as an operator who removes the `! ` gets them.
func iosxeWithConsoleLists(t *testing.T, cmds []string) []string {
	t.Helper()
	at := slices.Index(cmds, "aaa authorization console")
	if at < 0 {
		t.Fatal("the file has no `aaa authorization console`")
	}
	return slices.Concat(cmds[:at], iosxeConsoleLists, cmds[at:])
}

// The console's own lists ship commented out (decision 74): break-glass is for when port49 can't answer. With the `! ` removed
// the file is the one the lab pasted, line for line, so turning them on needs no new order.
func TestTheIOSXEConsoleListsShipOff(t *testing.T) {
	for _, transport := range []string{"tcp", "tls"} {
		t.Run(transport, func(t *testing.T) {
			body := raw(t, "cisco_iosxe", transport, ".cfg")
			var off strings.Builder
			for _, l := range iosxeConsoleLists {
				off.WriteString("! " + l + "\n")
			}
			if !strings.Contains(body, "\n"+off.String()+"aaa authorization console\n") {
				t.Error("the twelve console lines are not commented out, in the measured order, right ahead of `aaa authorization console`")
			}
			cmds := commands(t, "cisco_iosxe", transport, ".cfg")
			rendered, err := Render("cisco_iosxe", transport, labValues(), labKey)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range slices.Concat(cmds, rendered) {
				if strings.Contains(c, "CONSOLE") || strings.HasPrefix(c, "line con") {
					t.Errorf("a console line ships active: %q", c)
				}
			}
			// The file with the lines on is the measured file: the lists, then `aaa authorization console`, then the default lists.
			on := iosxeWithConsoleLists(t, cmds)
			if at := slices.Index(on, "aaa authorization console"); at < len(iosxeConsoleLists) || on[at-1] != "exit" || on[at+1] != "aaa authentication login default group port49 local" {
				t.Error("with the lines on, the file is not in the measured order")
			}
			// How to turn them off, as the lab typed it, and after how to turn them on.
			_, text, ok := strings.Cut(body, "To turn them off again")
			if !ok || strings.Index(body, "To turn them on") > strings.Index(body, "To turn them off again") {
				t.Fatal("the file does not say how to turn the lines on and then off again")
			}
			text, _, _ = strings.Cut(text, "Keep `aaa authorization console`")
			var got []string
			for _, l := range strings.Split(text, "\n") {
				if c, ok := strings.CutPrefix(l, "!        "); ok {
					got = append(got, c)
				}
			}
			if !slices.Equal(got, iosxeConsoleListsOff) {
				t.Errorf("the lines that turn the console lists off are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(iosxeConsoleListsOff, "\n"))
			}
			for _, want := range []string{"ship OFF", "port49 recommends leaving them off", "A shared account doesn't say who logged in",
				"any local account's password gets in on the console while port49 works", "check that an enable secret is set",
				"take this router out of the inventory, or stop every port49d it uses", "break-glass logs in at level 15, and `configure terminal` opened configuration mode: after each paste the lab finished again",
				"The console was not tried then"} {
				if !strings.Contains(flat(body), want) {
					t.Errorf("the file lacks %q", want)
				}
			}
			// Nothing in the steps sends an operator to the console while port49 works.
			steps, _, _ := strings.Cut(body, "\naaa new-model\n")
			for _, never := range []string{"Log in on the console with break-glass", "or break-glass on the console", "but only on the console"} {
				if strings.Contains(flat(steps), never) {
					t.Errorf("the steps still say %q: with the lists off the console refuses break-glass while port49 works", never)
				}
			}
		})
	}
	// The turn-off lines are the lab's: a run of the list that takes port49 off a router, less the line the files keep.
	var typed []string
	for _, l := range iosxeTakeOff {
		if (strings.Contains(l, "CONSOLE") || l == "line con 0" || l == "exit") && l != "no aaa authorization console" {
			typed = append(typed, l)
		}
	}
	if !slices.Equal(typed, iosxeConsoleListsOff) {
		t.Errorf("iosxeConsoleListsOff is not what the lab typed:\n%s", strings.Join(typed, "\n"))
	}
	// The device page gives the same lines, and sends nobody to the console while port49 works.
	// The lines are on the details page, with the rest of what the lab measured about the console's own lists.
	b, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "admin", "devices", "cisco-ios-xe-details.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "**To turn them off again:**")
	_, text, _ = strings.Cut(text, "```text\n")
	text, _, ok := strings.Cut(text, "\n```")
	if !ok || !slices.Equal(strings.Split(text, "\n"), iosxeConsoleListsOff) {
		t.Errorf("the page's lines that turn the console lists off are\n%s", text)
	}
	task, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "admin", "devices", "cisco-ios-xe.md"))
	if err != nil {
		t.Fatal(err)
	}
	steps, _, _ := strings.Cut(string(task), "### The console")
	for _, never := range []string{"Log in on the console with break-glass", "Break-glass on the console.", "but only on the console", "Keep a console path"} {
		if strings.Contains(steps, never) || strings.Contains(string(task), "Keep a console path") || strings.Contains(string(b), "Keep a console path") {
			t.Errorf("the page still says %q", never)
		}
	}
}

// The steps come before the first command: how to paste, who can save, and the way out of a paste that stopped halfway.
func TestTheReferencesSayHowToPaste(t *testing.T) {
	for _, p := range []struct{ name, device string }{{"cisco_iosxe", "router"}, {"arista_eos", "switch"}} {
		for transport, wait := range map[string]string{"tcp": "1 minute", "tls": "2 minutes"} {
			where, body := p.name+" "+transport, raw(t, p.name, transport, ".cfg")
			steps, _, _ := strings.Cut(body, "\n"+commands(t, p.name, transport, ".cfg")[0]+"\n")
			pasteSteps(t, where, flat(steps), "this "+p.device)
			// Without it every line of the paste is refused: the file doesn't enter configuration mode itself.
			mode := map[string]string{"cisco_iosxe": "`configure terminal`", "arista_eos": "Type `enable`, then `configure`"}[p.name]
			if n := strings.Count(flat(steps), mode); n < 2 {
				t.Errorf("%s: says %s %d times, want it before the paste and before the second one", where, mode, n)
			}
			if n := strings.Count(flat(steps), "wait "+wait); n != 2 {
				t.Errorf("%s: says to wait %s %d times, want twice", where, wait, n)
			}
		}
	}
	for where, device := range map[string]string{
		"deploy/device-aaa/README.md":             "the device",
		"docs/site/admin/devices/cisco-ios-xe.md": "the router",
		"docs/site/admin/devices/arista-eos.md":   "the switch",
	} {
		b, err := os.ReadFile(filepath.Join(repoRoot(), filepath.FromSlash(where)))
		if err != nil {
			t.Fatal(err)
		}
		text := pasteSections(string(b))
		text = flat(text)
		pasteSteps(t, where, text, device)
		for _, want := range []string{"NetBox or Nautobot, change it there", "inventory.md#a-deliberate-large-removal", "1 minute over TCP, or 2 minutes over TLS",
			"over plain TCP only", "type `enable`, then `configure`", "type `configure terminal`"} {
			if page := strings.TrimSuffix(filepath.Base(where), ".md"); page == "arista-eos" && strings.Contains(want, "terminal") || page == "cisco-ios-xe" && strings.Contains(want, "enable") {
				continue // the other platform's
			}
			if !strings.Contains(strings.ToLower(text), strings.ToLower(want)) {
				t.Errorf("%s lacks %q", where, want)
			}
		}
	}
}

// pasteSections is the text that holds the paste steps and the way out of a paste that stopped. The device pages
// have it under "Paste it, step by step" and "Locked out partway"; the README under "Paste the file".
func pasteSections(page string) string {
	if _, text, ok := strings.Cut(page, "## Paste it, step by step\n"); ok {
		text, _, _ = strings.Cut(text, "\n## Check that it works")
		_, locked, _ := strings.Cut(page, "\n## Locked out partway\n")
		locked, _, _ = strings.Cut(locked, "\n## What happens when port49 is down")
		return text + "\n" + locked
	}
	_, text, _ := strings.Cut(page, "## Paste the file\n")
	text, _, _ = strings.Cut(text, "\n## ")
	return text
}

// pasteSteps checks the steps, in order. Stopping port49d takes port49 away from every other device too, so the text says it once,
// for the two cases where no other device loses anything.
func pasteSteps(t *testing.T, where, text, device string) {
	t.Helper()
	at := -1
	for _, want := range []string{"Log in over SSH with break-glass", "without a pause", "look for refused lines", "port49: this session was not authenticated by port49", "% Invalid input", "probably a placeholder wasn't replaced", "in the inventory yet, add it on every port49d",
		"as a port49 user, and save", "it refuses break-glass's commands", "with a port49 login that may configure it", "save with `write memory` in that session before you start port49d again"} {
		i := strings.Index(text, want)
		if i < 0 {
			t.Errorf("%s lacks %q", where, want)
		}
	}
	for _, want := range []string{"Take " + device + " out of the inventory on every port49d it uses", "Check that each port49d has loaded the change",
		"again", "back in the inventory, ", "In two cases only, stop port49d on every server " + device + " uses",
		"port49d can't reach its store", "is the only device in the inventory"} {
		i := strings.Index(text[at+1:], want)
		if i < 0 {
			t.Errorf("%s lacks %q, or has it out of order", where, want)
			continue
		}
		at += 1 + i
	}
	if n := strings.Count(text, "stop port49d on"); n != 1 {
		t.Errorf("%s says to stop port49d %d times, want once", where, n)
	}
}

// The way to take port49 off a router is the one that TestL98BackOut typed on both versions, in its order.
// iosxeTakeOff is every line that takes port49 off an IOS XE router, in the order TestL98BackOut typed them.
var iosxeTakeOff = []string{
	"no aaa authorization commands 15 default group port49 local",
	"no aaa authorization config-commands",
	"no aaa authorization commands 7 default group port49 local",
	"no aaa authorization commands 1 default group port49 local",
	"no privilege exec level 7 clear counters",
	"no aaa accounting commands 15 default start-stop group port49",
	"no aaa accounting commands 7 default start-stop group port49",
	"no aaa accounting commands 1 default start-stop group port49",
	"no aaa accounting exec default start-stop group port49",
	"no aaa authentication enable default group port49",
	"aaa authorization exec default local",
	"aaa authentication login default local",
	"no aaa authorization console",
	"line con 0",
	" no authorization commands 15 CONSOLE",
	" no authorization commands 7 CONSOLE",
	" no authorization commands 1 CONSOLE",
	" no authorization exec CONSOLE",
	" no login authentication CONSOLE",
	"exit",
	"no aaa authorization commands 15 CONSOLE local",
	"no aaa authorization commands 7 CONSOLE local",
	"no aaa authorization commands 1 CONSOLE local",
	"no aaa authorization exec CONSOLE local",
	"no aaa authentication login CONSOLE local",
	"no aaa group server tacacs+ port49",
	"no tacacs server port49-1",
	"no tacacs server port49-2",
}

func TestThePageTakesPort49OffARouterAsTheLabDid(t *testing.T) {
	want := iosxeTakeOff
	b, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "admin", "devices", "cisco-ios-xe.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "## Turning it off again {#take-port49-off-the-router}\n")
	_, text, _ = strings.Cut(text, "```text\n")
	text, _, ok := strings.Cut(text, "\n    ```")
	var got []string
	for _, l := range strings.Split(text, "\n") {
		got = append(got, strings.TrimPrefix(l, "    "))
	}
	if !ok || !slices.Equal(got, want) {
		t.Errorf("the page has\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Nothing else of the file stays but what the page names.
	stays := map[string]bool{"aaa new-model": true, "privilege exec level 15 clear counters": true, "privilege exec level 1 clear": true}
	for _, c := range commands(t, "cisco_iosxe", "tcp", ".cfg") {
		if strings.HasPrefix(c, "privilege ") && !slices.Contains(want, "no "+c) && !stays[c] {
			t.Errorf("the file's %q is neither taken off nor named as staying", c)
		}
	}
}

// The way to take port49 off a switch is the one L98 typed (cell A2b): the file's lines undone from the last to the first.
func TestTheEOSBackOutUndoesTheFileFromTheEnd(t *testing.T) {
	var want []string
	for _, c := range commands(t, "arista_eos", "tcp", ".cfg") {
		if !strings.HasPrefix(c, " ") {
			c, _, _ = strings.Cut(c, " key ")
			want = append([]string{"no " + c}, want...)
		}
	}
	b, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "admin", "devices", "arista-eos.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "## Turning it off again {#take-port49-off-the-switch}\n")
	_, text, _ = strings.Cut(text, "```text\n")
	text, _, _ = strings.Cut(text, "```")
	var got []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			got = append(got, l)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("the page has\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The two EOS console lines ship commented out (L97). With no enable password set, `enable` on the console asks for
// nothing and gives full access to anyone who can log in there, so a file pasted as it stands must not carry them.
// The commented-out lines stay in the file so an operator who has set the password can turn them on.
func TestTheEOSConsoleLinesShipOff(t *testing.T) {
	lines := []string{"aaa authentication login console local", "aaa authentication enable console local"}
	for _, transport := range []string{"tcp", "tls"} {
		t.Run(transport, func(t *testing.T) {
			body := raw(t, "arista_eos", transport, ".cfg")
			off := make([]int, len(lines))
			for i, l := range lines {
				off[i] = strings.Index(body, "\n! "+l+"\n")
				if off[i] < 0 {
					t.Errorf("%q is not in the file as a commented-out line", l)
				}
			}
			// The login line comes first, then the enable line (L97: the login line alone does not open the console; the
			// enable line does without the password), so a paste that stops after one line leaves it not open.
			if off[0] >= 0 && off[1] >= 0 && off[0] > off[1] {
				t.Error("the enable line comes before the login line")
			}
			for _, c := range commands(t, "arista_eos", transport, ".cfg") {
				if strings.Contains(c, " console ") && strings.HasPrefix(strings.TrimSpace(c), "aaa authentication") {
					t.Errorf("a console list ships active: %q", c)
				}
			}
			rendered, err := Render("arista_eos", transport, labValues(), labKey)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range rendered {
				if strings.Contains(c, "authentication enable console") || strings.Contains(c, "authentication login console") {
					t.Errorf("a rendered file carries %q", c)
				}
			}
			// The instruction to set the password comes first, and nothing in the file is a password.
			set := strings.Index(strings.ToLower(body), "set the switch's own enable password")
			if set < 0 || (off[0] >= 0 && set > off[0]) {
				t.Error("the file does not say to set the switch's own enable password before the console lines")
			}
			for _, c := range commands(t, "arista_eos", transport, ".cfg") {
				if strings.HasPrefix(strings.TrimSpace(c), "enable ") {
					t.Errorf("the file carries an enable line: %q", c)
				}
			}
		})
	}
}

// The XR console lines ship commented out (L100, decision 73). Active, they let any local account in on the console
// with no decision recorded by port49, and refuse port49 users there. The commented-out lines stay in the file, in the
// order the lab committed them, with what they cost and how to take them out again.
func TestTheXRConsoleLinesShipOff(t *testing.T) {
	lines := []string{
		"aaa authentication login CONSOLE local",
		"aaa authorization exec CONSOLE local",
		"aaa authorization commands CONSOLE local",
		"line console",
		" login authentication CONSOLE",
		" authorization exec CONSOLE",
		" authorization commands CONSOLE",
	}
	backOut := []string{
		"line console",
		" no login authentication CONSOLE",
		" no authorization exec CONSOLE",
		" no authorization commands CONSOLE",
		"!",
		"no aaa authentication login CONSOLE local",
		"no aaa authorization exec CONSOLE local",
		"no aaa authorization commands CONSOLE local",
	}
	for _, transport := range []string{"tcp", "tls"} {
		t.Run(transport, func(t *testing.T) {
			body := raw(t, "cisco_iosxr", transport, ".cfg")
			var off strings.Builder
			for _, l := range lines {
				off.WriteString("! " + l + "\n")
			}
			if !strings.HasSuffix(body, "\n"+off.String()) {
				t.Errorf("the file does not end with the seven console lines, commented out, in the measured order:\n%s", off.String())
			}
			var out strings.Builder
			for _, l := range backOut {
				out.WriteString("!   " + l + "\n")
			}
			if !strings.Contains(body, "\n"+out.String()) {
				t.Errorf("the file does not give the measured lines that take the console lines out again:\n%s", out.String())
			}
			for _, want := range []string{"ship OFF", "Any local account's password gets in on the console",
				"port49 users can't log in on the console", "Not measured on a hardware router"} {
				if !strings.Contains(body, want) {
					t.Errorf("the file does not say %q", want)
				}
			}
			active := func(cs []string, what string) {
				for _, c := range cs {
					if strings.Contains(c, "CONSOLE") || strings.HasPrefix(strings.TrimSpace(c), "line console") {
						t.Errorf("%s carries a console line: %q", what, c)
					}
				}
			}
			active(commands(t, "cisco_iosxr", transport, ".cfg"), "the file")
			rendered, err := Render("cisco_iosxr", transport, labValues(), labKey)
			if err != nil {
				t.Fatal(err)
			}
			active(rendered, "a rendered file")
		})
	}
}

// The EOS console steps check the open case and say how to back out, and every file that says break-glass reaches level
// 15 over SSH says it is while port49d is stopped (L96: with port49d up or answering ERROR there is no SSH session). The
// steps come before the reasons.
func flat(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n!", " ")), " ")
}

func TestTheConsoleStepsCheckTheEnablePasswordAndSayWhenSSHWorks(t *testing.T) {
	for _, transport := range []string{"tcp", "tls"} {
		body := flat(raw(t, "arista_eos", transport, ".cfg"))
		for _, want := range []string{"include ^enable password", "must ASK for a password", "refuse a wrong one",
			"no aaa authentication login console local", "no aaa authentication enable console local",
			"If the paste stops after the login line, the console is not open",
			// Why the lines are there, and why they ship off.
			"while port49d can't reach its store, break-glass has full access neither over SSH nor on the console without them",
			"They ship off because they need the switch's own enable password"} {
			if !strings.Contains(body, want) {
				t.Errorf("arista_eos %s lacks %q", transport, want)
			}
		}
		if strings.Contains(body, "login line is safe") {
			t.Errorf("arista_eos %s calls the half-done paste safe: break-glass has no full control there", transport)
		}
		if strings.Index(body, "no aaa authentication enable console local") > strings.Index(body, "no aaa authentication login console local") {
			t.Errorf("arista_eos %s: the enable line comes off first, the reverse of the paste", transport)
		}
		// The password is kept with the break-glass credentials, which a team shares: never "a value only you know".
		if !strings.Contains(body, "keep it with the break-glass credentials") || strings.Contains(body, "enable password, by hand, with a value only you know") {
			t.Errorf("arista_eos %s: the enable password's custody is wrong", transport)
		}
	}
	body := flat(raw(t, "arista_eos", "tcp", ".cfg"))
	// The earlier enable list, with no password set, has two cases: the console one needs nothing to happen during
	// `enable`; only the SSH one needs port49d to lose its store while the prompt is up.
	for _, want := range []string{"Over SSH it gets full control only while port49d is stopped (L96), or this switch is out of the inventory",
		"If port49d can't reach its store, the console asks for a password and accepts an empty one",
		"If port49d loses its store while a port49 user is at the `enable` password prompt over SSH, an empty answer gives them full control"} {
		if !strings.Contains(body, want) {
			t.Errorf("arista_eos.cfg lacks %q", want)
		}
	}
}

func TestRenderRefusesUnsafeValues(t *testing.T) {
	for _, mut := range []func(*Values){
		func(v *Values) { v.MgmtVRF = "mgmt\nreload" },
		func(v *Values) { v.Servers[1] = v.Servers[0] },
		func(v *Values) { v.Servers[0] = "" },
		func(v *Values) { v.Servers[1] = "" },
	} {
		v := labValues()
		mut(&v)
		if _, err := Render("cisco_iosxe", "tcp", v, labKey); err == nil {
			t.Errorf("rendered %+v", v)
		}
	}
	if _, err := Render("juniper_junos", "tcp", labValues(), `k"x`); err == nil {
		t.Error("a key with a double quote rendered")
	}
	if _, err := Render("cisco_iosxe", "tcp", labValues(), "k\nreload"); err == nil {
		t.Error("a key with a line break rendered")
	}
}

// `set` on a Junos list adds to what is there, so a device already holding
// `authentication-order [ tacplus password ]` keeps password (L88 a, vJunos 23.4R2-S2.1: the
// local password was taken after a port49 deny). The file deletes the statement first.
func TestJunosDeletesAnExistingAuthenticationOrderFirst(t *testing.T) {
	for _, transport := range []string{"tcp", "tls"} {
		ext := ".set"
		lines := commands(t, "juniper_junos", transport, ext)
		at := -1
		for i, l := range lines {
			if strings.TrimSpace(l) == "set system authentication-order tacplus" {
				at = i
			}
		}
		if at < 1 || strings.TrimSpace(lines[at-1]) != "delete system authentication-order" {
			t.Errorf("%s: the line before `set system authentication-order tacplus` is not `delete system authentication-order`", transport)
		}
	}
}

// XR reserves the name "default": a group's `vrf default` commits as a semantic error and the
// whole commit reverts (L88, XRd 26.1.1, `show configuration failed`). The file ships both
// forms: the group's vrf line carries a render directive that drops it for the default VRF.
func TestTheXRGroupVRFIsForANamedVRFOnly(t *testing.T) {
	has := func(lines []string, want string) bool {
		for _, l := range lines {
			if l == want {
				return true
			}
		}
		return false
	}
	for _, vrf := range []string{"default", "mgmt"} {
		v := labValues()
		v.MgmtVRF = vrf
		lines, err := Render("cisco_iosxr", "tcp", v, "k")
		if err != nil {
			t.Fatal(err)
		}
		if !has(lines, "tacacs source-interface Loopback0 vrf "+vrf) {
			t.Errorf("%s: the source pin lost its vrf: %v", vrf, lines)
		}
		if got, want := has(lines, " vrf "+vrf), vrf != "default"; got != want {
			t.Errorf("%s: the group's vrf line present = %v, want %v", vrf, got, want)
		}
	}
	if !strings.Contains(raw(t, "cisco_iosxr", "tcp", ".cfg"), "reserves \"default\"") {
		t.Error("the XR file does not say XR reserves \"default\" for a group's vrf")
	}
}
