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
	want := []string{"<PORT49_1>", "<PORT49_2>", "<TACACS_KEY>", "<SOURCE_INTERFACE>", "<SOURCE_ADDRESS>", "<MGMT_VRF>",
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

// literalSecret reports a key, secret or password word followed by anything but the <TACACS_KEY> placeholder
// (after an optional cleartext type digit 0).
func literalSecret(l string) bool {
	if strings.HasPrefix(strings.TrimSpace(l), "certificate ") { // EOS: a file name, not a secret
		return false
	}
	l = strings.NewReplacer("<TACACS_KEY>", "@K@", `"`, "").Replace(l)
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
	// The key is on every plain server and appears as <TACACS_KEY> alone; an RFC 9887 server carries none.
	each(t, func(t *testing.T, name, transport, ext string) {
		has := strings.Contains(raw(t, name, transport, ext), "<TACACS_KEY>")
		if has == (transport == "tls") {
			t.Errorf("<TACACS_KEY> present = %v on a %s reference", has, transport)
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
			if strings.Contains(l, "<TACACS_KEY>") || strings.Contains(l, "secret") {
				t.Errorf("a TLS reference carries a TACACS+ key: %q", l)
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

// What was measured over TLS is said on the setup pages: the steps weren't. The order itself is held by
// TestTheFilesAreTheMeasuredLinesInTheMeasuredOrder.
func TestTheSetupPagesSayTheStepsWereMeasuredOverTCPOnly(t *testing.T) {
	for _, page := range []string{"arista-eos", "cisco-ios-xe"} {
		if !strings.Contains(flat(setupPage(t, page)), "over plain TCP only") {
			t.Errorf("%s doesn't say that its steps were measured over plain TCP only", page)
		}
	}
}

// maxComments is how many comment lines a file may have. A reader looks for the lines to paste: the reasons, the steps and the
// optional lines are on the setup page and the details page.
const maxComments = 22

func TestTheFilesAreConfigurationWithAFewComments(t *testing.T) {
	each(t, func(t *testing.T, name, transport, ext string) {
		page := map[string]string{"arista_eos": "arista-eos", "cisco_iosxe": "cisco-ios-xe", "cisco_nxos": "cisco-nx-os",
			"cisco_iosxr": "cisco-ios-xr", "juniper_junos": "juniper-junos", "nokia_srlinux": "nokia-sr-linux"}[name]
		body, n := raw(t, name, transport, ext), 0
		for _, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
			if isComment(l) {
				n++
			}
			if regexp.MustCompile(`\bL\d+\b`).MatchString(l) {
				t.Errorf("%q names a lab entry: that belongs on the details page", l)
			}
		}
		if n > maxComments {
			t.Errorf("%d comment lines, want at most %d", n, maxComments)
		}
		if !strings.Contains(body, "https://blanketfish.github.io/port49/latest/install/device/"+page+"/\n") {
			t.Error("the file doesn't name its setup page")
		}
		if want := `--8<-- "deploy/device-aaa/` + filepath.Base(path(name, transport, ext)) + `"`; !strings.Contains(setupPage(t, page), want) {
			t.Errorf("the setup page doesn't show the file: want %s", want)
		}
	})
}

// Getting a certificate means waiting for a CA, and on IOS XE a pause after `aaa new-model` leaves the console open. So the
// certificate is a step before the paste, and the trustpoints it needs are the first lines, a paste of their own.
func TestTheTLSFilesTakeTheCertificateFirst(t *testing.T) {
	for page, step := range map[string]string{"arista-eos": "security pki certificate generate signing-request", "cisco-ios-xe": "crypto pki enroll <CERT_ID>"} {
		body := setupPage(t, page)
		cert, paste := strings.Index(body, step), strings.Index(body, "## Paste it, step by step")
		if cert < 0 || cert > paste {
			t.Errorf("%s: the certificate isn't a step before the paste", page)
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

// The secret comes before the paste: with none, `enable` on the console asks for nothing until the enable line is in.
func TestTheIOSXEPageSetsTheEnableSecretBeforeThePaste(t *testing.T) {
	const enable = "aaa authentication enable default group port49"
	for _, transport := range []string{"tcp", "tls"} {
		cmds := commands(t, "cisco_iosxe", transport, ".cfg")
		for _, c := range cmds {
			if strings.HasPrefix(strings.TrimSpace(c), "enable ") {
				t.Errorf("%s: the file sets an enable secret itself", transport)
			}
		}
		if !slices.Contains(cmds, enable) {
			t.Errorf("%s: the file lacks %q", transport, enable)
		}
		if !strings.Contains(raw(t, "cisco_iosxe", transport, ".cfg"), "ithout a pause") {
			t.Errorf("%s: the file doesn't say to paste it without a pause", transport)
		}
	}
	page := setupPage(t, "cisco-ios-xe")
	secret, paste := strings.Index(page, "enable secret <"), strings.Index(page, "Paste the whole configuration")
	if secret < 0 || paste < 0 || secret > paste {
		t.Errorf("the page must set the enable secret (at %d) before the paste (at %d)", secret, paste)
	}
}

// iosxeConsoleLists are the console's own lists, as L96 measured them (candidate B) and L98 pasted them: the setup page has them,
// in this order, to put right ahead of `aaa authorization console`.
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

// iosxeWithConsoleLists is a file's commands with the console's own lists turned on, as an operator who puts them in gets them.
func iosxeWithConsoleLists(t *testing.T, cmds []string) []string {
	t.Helper()
	at := slices.Index(cmds, "aaa authorization console")
	if at < 0 {
		t.Fatal("the file has no `aaa authorization console`")
	}
	return slices.Concat(cmds[:at], iosxeConsoleLists, cmds[at:])
}

// The console's own lists aren't in the files (decision 74): break-glass is for when port49 can't answer. With the setup page's
// lines put in, the file is the one the lab pasted, line for line.
func TestTheIOSXEConsoleListsShipOff(t *testing.T) {
	optionalLines(t, "cisco-ios-xe", iosxeConsoleLists)
	if !strings.Contains(flat(setupPage(t, "cisco-ios-xe")), "right above `aaa authorization console`") {
		t.Error("the page doesn't say where the lines go")
	}
	for _, transport := range []string{"tcp", "tls"} {
		t.Run(transport, func(t *testing.T) {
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
	b, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "agents", "platforms", "cisco-ios-xe.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "**To turn them off again:**")
	_, text, _ = strings.Cut(text, "```text title=\"On the device\"\n")
	text, _, ok := strings.Cut(text, "\n```")
	if !ok || !slices.Equal(strings.Split(text, "\n"), iosxeConsoleListsOff) {
		t.Errorf("the page's lines that turn the console lists off are\n%s", text)
	}
	task, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "install", "device", "cisco-ios-xe.md"))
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
func TestTheSetupPagesSayHowToPaste(t *testing.T) {
	for where, device := range map[string]string{
		"docs/site/install/device/cisco-ios-xe.md": "the router",
		"docs/site/install/device/arista-eos.md":   "the switch",
	} {
		b, err := os.ReadFile(filepath.Join(repoRoot(), filepath.FromSlash(where)))
		if err != nil {
			t.Fatal(err)
		}
		text := pasteSections(string(b))
		text = flat(text)
		pasteSteps(t, where, text, device)
		for _, want := range []string{"NetBox or Nautobot, change it there", "remove-many.md#a-deliberate-large-removal", "1 minute over TCP, or 2 minutes over TLS",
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
		locked, _, _ = strings.Cut(locked, "\n## Turn it off again")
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
	b, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "install", "device", "cisco-ios-xe.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "## Turn it off again\n")
	_, text, _ = strings.Cut(text, "```text title=\"On the device\"\n")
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
	b, err := os.ReadFile(filepath.Join(repoRoot(), "docs", "site", "install", "device", "arista-eos.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, text, _ := strings.Cut(string(b), "## Turn it off again\n")
	_, text, _ = strings.Cut(text, "```text title=\"On the device\"\n")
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

// The two EOS console lines aren't in the files (L97). With no enable password set, `enable` on the console asks for nothing and
// gives full access to anyone who can log in there. The setup page has them, the login line first: a paste that stops after it
// leaves the console not open.
func TestTheEOSConsoleLinesShipOff(t *testing.T) {
	optionalLines(t, "arista-eos", []string{"aaa authentication login console local", "aaa authentication enable console local"})
	if !strings.Contains(setupPage(t, "arista-eos"), "Set the switch's own enable password first.") {
		t.Error("the page doesn't say to set the enable password before the console lines")
	}
	for _, transport := range []string{"tcp", "tls"} {
		for _, c := range commands(t, "arista_eos", transport, ".cfg") {
			if strings.Contains(c, " console ") || strings.HasPrefix(strings.TrimSpace(c), "enable ") {
				t.Errorf("%s: the file carries %q", transport, c)
			}
		}
	}
}

// The XR console lines aren't in the files (L100, decision 73). They let any local account in on the console with no decision
// recorded by port49, and refuse port49 users there. The setup page has them in the order the lab committed them, with what they
// cost, and the details page has how to take them out again.
func TestTheXRConsoleLinesShipOff(t *testing.T) {
	optionalLines(t, "cisco-ios-xr", []string{
		"aaa authentication login CONSOLE local",
		"aaa authorization exec CONSOLE local",
		"aaa authorization commands CONSOLE local",
		"line console",
		" login authentication CONSOLE",
		" authorization exec CONSOLE",
		" authorization commands CONSOLE",
	})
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
	if !strings.Contains(detailsPage(t, "cisco-ios-xr"), "\n"+strings.Join(backOut, "\n")+"\n") {
		t.Error("the details page does not give the measured lines that take the console lines out again")
	}
	if !strings.Contains(setupPage(t, "cisco-ios-xr"), "port49 users can't log in there") {
		t.Error("the page doesn't say what the lines cost")
	}
	for _, transport := range []string{"tcp", "tls"} {
		for _, c := range commands(t, "cisco_iosxr", transport, ".cfg") {
			if strings.Contains(c, "CONSOLE") || strings.HasPrefix(strings.TrimSpace(c), "line console") {
				t.Errorf("%s: the file carries a console line: %q", transport, c)
			}
		}
	}
}

func setupPage(t *testing.T, name string) string {
	t.Helper()
	return docsPage(t, "install", "device", name)
}
func detailsPage(t *testing.T, name string) string {
	t.Helper()
	return docsPage(t, "agents", "platforms", name)
}

func docsPage(t *testing.T, dir ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{repoRoot(), "docs", "site"}, dir...)...) + ".md")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// optionalLines checks that a setup page's section on the console gives exactly these lines, in this order, and says to leave them out.
func optionalLines(t *testing.T, page string, want []string) {
	t.Helper()
	_, text, ok := strings.Cut(setupPage(t, page), " {#console-lines}\n")
	if !ok || !strings.HasPrefix(strings.TrimSpace(text), "Leave these lines out unless you need them.") {
		t.Fatalf("%s: no section on the optional console lines that starts with leaving them out", page)
	}
	_, text, _ = strings.Cut(text, "```text title=\"On the device\"\n")
	text, _, _ = strings.Cut(text, "\n```")
	if got := strings.Split(text, "\n"); !slices.Equal(got, want) {
		t.Errorf("%s: the optional lines are\n%s\nwant\n%s", page, text, strings.Join(want, "\n"))
	}
}

// The EOS console steps check the open case and say how to back out, and every file that says break-glass reaches level
// 15 over SSH says it is while port49d is stopped (L96: with port49d up or answering ERROR there is no SSH session). The
// steps come before the reasons.
func flat(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n!", " ")), " ")
}

func TestTheConsoleStepsCheckTheEnablePassword(t *testing.T) {
	body := flat(detailsPage(t, "arista-eos"))
	for _, want := range []string{"include ^enable password", "must ask for a password", "refuse a wrong one",
		"If the paste stops after the login line, the console is not open",
		"While port49d can't reach its store, break-glass has full access neither over SSH nor on the console without them",
		"because they need the switch's own enable password"} {
		if !strings.Contains(body, want) {
			t.Errorf("the EOS details page lacks %q", want)
		}
	}
	if strings.Index(body, "no aaa authentication enable console local") > strings.Index(body, "no aaa authentication login console local") {
		t.Error("the enable line comes off first, the reverse of the paste")
	}
	// The password is kept with the break-glass password, which a team shares.
	if !strings.Contains(setupPage(t, "arista-eos"), "Store both together.") {
		t.Error("the setup page doesn't say to keep the enable password with the break-glass password")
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
	if !strings.Contains(detailsPage(t, "cisco-ios-xr"), "XR reserves `default` as a VRF name") {
		t.Error("the details page does not say XR reserves `default` for a group's vrf")
	}
}
