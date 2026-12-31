package platform

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// With branch M's switch on, a projected Junos device passes only with no
// management service but the CLI's: anything else under system services,
// an unknown name included, and REST, J-Web or extension-service at any
// hierarchy fail. Input not in the one form the check reads is refused, a
// group definition included, since a service behind one could be missed
// (plan 5b pre-flight C1).
func TestCheckServices(t *testing.T) {
	d := junosProjected(BitDeliveryLocalUserName)
	if !RPCServicesChecked(d) {
		t.Fatal("the switch is branch M's, on where no entry deny is sent: no wire deny binds a NETCONF RPC (L12-netconf-juniper_*.md)")
	}
	rpcServicesOff = false
	defer func() { rpcServicesOff = true }()
	if f, err := CheckServices(d, []byte("set system services netconf ssh\n")); f != nil || err != nil {
		t.Fatalf("off: %v %v", f, err)
	}
	rpcServicesOff = true
	clean := "set version 21.4R3.15\nset system host-name srx1\nset system services ssh root-login deny\n" +
		"set system services telnet\n" +
		"set interfaces fxp0 description \"rest of the lab\"\ndeactivate system services netconf\n"
	if f, err := CheckServices(d, []byte(clean)); len(f) != 0 || err != nil {
		t.Fatalf("clean: %+v %v", f, err)
	}
	for _, line := range []string{"set system services netconf ssh", "set system services xnm-ssl",
		"set system services rest http port 3000", "set system services web-management https interface fxp0",
		"set system services extension-service request-response grpc", "set system services outbound-ssh client c",
		"set system services frobnicate", "set services rest control", "set system services dhcp-local-server group g"} {
		f, err := CheckServices(d, []byte(clean+line+"\n"))
		if err != nil || len(f) != 1 || f[0].Text != line || !strings.Contains(f[0].Says, "restricted user") {
			t.Errorf("%s: %+v %v", line, f, err)
		}
	}
	// A group line is refused at its line: the inherited capture prints none
	// (decision 44 ruling 7; L57).
	if _, err := CheckServices(d, []byte(clean+"set groups g system services rest\n")); err == nil ||
		!strings.HasPrefix(err.Error(), "line 7 ") || !strings.Contains(err.Error(), ConfigCapture) {
		t.Errorf("a group definition: %v", err)
	}
	for _, bad := range []string{"system {\n    services {\n        rest;\n    }\n}\n", ""} {
		if _, err := CheckServices(d, []byte(bad)); err == nil || !strings.Contains(err.Error(), ConfigCapture) {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
	eos, _ := DialectFor("arista_eos")
	if RPCServicesChecked(eos) {
		t.Error("the check is a projected Junos adapter's")
	}
}

// The check is hunted for a way around it: a service written where a
// prefix check would not look, or hidden by a form the check cannot read.
// A statement that could enable a service is a finding; a capture that could
// hide one is refused (plan 5b Task 13a).
func TestCheckServicesBypasses(t *testing.T) {
	d := junosProjected(BitDeliveryLocalUserName)
	if !RPCServicesChecked(d) {
		t.Fatal("branch M's switch is off")
	}
	clean := "set version 23.4R2-S2.1\nset system host-name srx1\nset system services ssh\n"
	// Each is a finding, the line quoted back as it was read.
	for _, line := range []string{
		"set system services xnm-ssh",
		"set system services xnm-clear-text",
		"set system services netconf ssh port 830",
		"set system services netconf rfc-compliant",
		"set system services ftp",
		"set system services \"netconf\"",
		"set system services \"ssh telnet\"",
		"set \"system\" services netconf ssh",
		"set system \"services\" netconf ssh",
		"set logical-systems ls1 system services netconf ssh",
		"set tenants t1 system services netconf ssh",
		"set Logical-Systems ls1 system services netconf ssh",
		"set Tenants t1 system services netconf ssh",
		"set \"logical-systems\" ls1 system services netconf ssh",
		"set system services telnet netconf ssh",
		"set system services telnet xnm-clear-text",
		"set system services telnet \"connection-limit 5\"",
		"set logical-systems ls1 system services rest http",
		"set logical-systems \"ls1\" system services web-management http",
		"set system services ssh sftp-server extension-service",
		"set routing-options rest",
		"set services REST control",
		"set services \"rest\"",
		"set system services Web-Management http",
		"set system extension-service application file a.py",
		"set system services\tnetconf\tssh",
		"set system services netconf ssh\r",
		"  set system services netconf ssh",
	} {
		f, err := CheckServices(d, []byte(clean+line+"\n"))
		if err != nil || len(f) != 1 || !strings.Contains(f[0].Says, "restricted user") {
			t.Errorf("%q: %+v %v", line, f, err)
		}
	}
	// Each could hide a service behind something the check cannot resolve,
	// so the capture is refused, the capture named and no line quoted.
	for _, bad := range []string{
		"set groups g system services netconf ssh",
		"set \"groups\" g system services netconf ssh",
		"set logical-systems ls1 groups g system services netconf ssh",
		"set apply-groups g",
		"set system apply-groups g",
		"set logical-systems ls1 apply-groups g",
		"set system services apply-groups g",
		"inactive: netconf;",
		"netconf { ssh; }",
		"system { services { netconf ssh; } }",
		"activate system services netconf",
		"delete system services ssh",
		"insert system services x before y",
		"root@srx1> show configuration | display set",
		"set system services \"netconf",
		"set system services net​conf",
		"set system services netconf\x00 ssh",
		"set system services \xffnetconf",
		"set system services telnet\vset system services netconf ssh",
		"set system services telnet\vnetconf ssh",
		"set system services telnet\fnetconf ssh",
		"set system services telnet\u0085netconf",
		"set system services telnet\u2028netconf",
		"set system services telnet\u2029netconf",
		"set system services telnet\u00a0netconf",
		"set system services telnet\u3000netconf",
		"\vset system services netconf ssh",
		"set system services netconf ssh\v",
		"set Groups g system services netconf ssh",
		"set logical-systems ls1 Apply-Groups g",
		"deactivate system apply-groups g",
		"protect apply-groups g",
	} {
		_, err := CheckServices(d, []byte(clean+bad+"\n"))
		if err == nil || !strings.HasPrefix(err.Error(), "line 4 ") || !strings.Contains(err.Error(), ConfigCapture) {
			t.Errorf("%q: %v", bad, err)
			continue
		}
		// Apart from the capture it names and its own wording, the error
		// holds no word of the line.
		words := func(s string) []string {
			return strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && r != '-' })
		}
		said := words(strings.ReplaceAll(err.Error(), ConfigCapture, ""))
		for _, w := range words(bad) {
			if len(w) > 3 && !slices.Contains([]string{"configuration", "display", "apply-groups"}, w) && slices.Contains(said, w) {
				t.Errorf("%q: the error quotes %q: %v", bad, w, err)
			}
		}
	}
	// Neither a deactivate nor a protect enables anything, a terminal's
	// prompt and a ## line are not configuration, a group's deactivate is no
	// `set groups` line, and a value is not a keyword.
	for _, ok := range []string{
		"deactivate system services netconf",
		"protect system services",
		"deactivate groups g",
		"{master:0}",
		"{master:0}[edit]",
		"## Last commit: 2026-09-25 10:00:00 UTC by root",
		"",
		"   ",
		"set interfaces ge-0/0/0 description \"the rest web-management extension-service apply-groups\"",
		"set interfaces ge-0/0/0 description \"say \\\"rest\\\" twice\"",
		"set system services ssh root-login deny",
		"set system services ssh protocol-version v2",
		"set system services telnet connection-limit 5",
		"set system services telnet rate-limit 5",
		"set system services telnet authentication-order tacplus",
		"set system services telnet",
		"set system services ssh \"client-alive-count-max\" 3",
		"set system login class c allow-configuration-regexps \"system services .*\"",
		"set system apply-groups-except g",
		"set system login class c apply-groups-except g",
	} {
		if f, err := CheckServices(d, []byte(clean+ok+"\n")); len(f) != 0 || err != nil {
			t.Errorf("%q: %+v %v", ok, f, err)
		}
	}
	// Under ssh only the transport's own options pass: sftp-server opens a
	// file-access subsystem no measured deny binds, tcp-forwarding a channel
	// to any port, and an option the list does not know fails, as does a
	// quoted value where the option belongs.
	for _, line := range []string{
		"set system services ssh sftp-server",
		"set system services ssh tcp-forwarding",
		"set system services ssh authorized-keys-command /var/tmp/k",
		"set system services ssh subsystem x",
		"set system services ssh frobnicate",
		"set system services ssh \"root-login deny\"",
		"set logical-systems ls1 system services ssh sftp-server",
	} {
		f, err := CheckServices(d, []byte(clean+line+"\n"))
		if err != nil || len(f) != 1 || !strings.Contains(f[0].Says, "restricted user") {
			t.Errorf("%q: %+v %v", line, f, err)
		}
	}
	for _, ok := range []string{"set system services ssh", "set system services ssh ciphers aes256-ctr",
		"set system services ssh macs hmac-sha2-256", "set system services ssh key-exchange ecdh-sha2-nistp256",
		"set system services ssh hostkey-algorithm no-ssh-dss", "set system services ssh rate-limit 10",
		"set system services ssh connection-limit 10", "set system services ssh no-tcp-forwarding",
		"set system services ssh no-passwords", "set system services ssh port 2222",
		"set system services ssh client-alive-interval 60", "set system services ssh max-sessions-per-connection 1",
		"set system services ssh rekey time-limit 60", "set system services ssh log-key-changes"} {
		if f, err := CheckServices(d, []byte(clean+ok+"\n")); len(f) != 0 || err != nil {
			t.Errorf("%q: %+v %v", ok, f, err)
		}
	}
	// A capture of nothing but a prompt holds no statement, and one of a
	// subtree — the system login port49 cares about — is not the whole
	// configuration, which begins with its set version line: a service
	// outside the subtree was never read (task 13a review I4).
	for _, partial := range []string{"{master:0}\n\n",
		"set system login class p49-readonly permissions view\nset system login user p49-readonly class p49-readonly\n",
		"set system services ssh\nset logical-systems ls1 version 21.4R3.15\n",
		"set system services ssh\ndeactivate version\n",
		"set system services ssh\nset version\n",
	} {
		if _, err := CheckServices(d, []byte(partial)); err == nil || !strings.Contains(err.Error(), ConfigCapture) {
			t.Errorf("%q: %v", partial, err)
		}
	}
	// A line longer than eachLine reads is an error, never a clean device.
	if _, err := CheckServices(d, []byte(clean+"set system host-name "+strings.Repeat("a", 2<<20)+"\n")); err == nil {
		t.Error("an over-long line read clean")
	}
	// Findings carry the line number the operator looks the line up by.
	f, err := CheckServices(d, []byte(clean+"deactivate system services netconf\nset system services netconf ssh\n"))
	if err != nil || len(f) != 1 || f[0].Line != 5 || f[0].Text != "set system services netconf ssh" {
		t.Errorf("line: %+v %v", f, err)
	}
}

// With the entry deny the four services L59 measured the deny
// closing pass, as NETCONF does: rest, xnm-clear-text, xnm-ssl and
// outbound-ssh (tests/lab/results/L59-juniper_*.md; decision 44 ruling 6 as
// amended 2026-12-17). Without it each still fails.
func TestCheckServicesPassesTheFourL59MeasuredUnderTheEntryDeny(t *testing.T) {
	d := junosProjected(BitDeliveryUserPermissions)
	d.RPCEntryDenies = []string{"junoscript **", "op **"}
	const version = "set version 23.4R2-S2.1\n"
	measured := []string{
		"set system services rest http port 3000",
		"set system services rest https server-certificate c",
		"set services rest control",
		"set system services xnm-clear-text",
		"set system services xnm-ssl local-certificate c",
		"set system services outbound-ssh client c",
		"set logical-systems ls1 system services rest http",
		"set routing-instances ri1 system services xnm-ssl",
	}
	for _, line := range measured {
		if f, err := CheckServices(d, []byte(version+line+"\n")); len(f) != 0 || err != nil {
			t.Errorf("%s: %+v %v", line, f, err)
		}
	}
	set12, _ := junosSet(true)
	if f, err := CheckServices(set12["juniper_junos"], []byte(version+measured[0]+"\n")); len(f) != 0 || err != nil {
		t.Errorf("the shipped set: %+v %v", f, err)
	}
	set11, _ := junosSet(false)
	for _, line := range measured {
		if f, err := CheckServices(set11["juniper_junos"], []byte(version+line+"\n")); err != nil || len(f) != 1 {
			t.Errorf("without the entry deny %s: %+v %v", line, f, err)
		}
	}
}

// With the entry deny the three services no lab cell measured,
// xnm-ssh, web-management and extension-service, still fail wherever they
// are written (decision 44 ruling 6).
func TestCheckServicesStillFailsTheThreeUnmeasuredUnderTheEntryDeny(t *testing.T) {
	d := junosProjected(BitDeliveryUserPermissions)
	d.RPCEntryDenies = []string{"junoscript **", "op **"}
	const version = "set version 23.4R2-S2.1\n"
	for _, line := range []string{
		"set system services xnm-ssh",
		"set system services web-management https interface fxp0",
		"set system services extension-service request-response grpc",
		"set system extension-service application file a.py",
		"set logical-systems ls1 system services Web-Management http",
		"set routing-instances ri1 system services xnm-ssh",
	} {
		if f, err := CheckServices(d, []byte(version+line+"\n")); err != nil || len(f) != 1 || f[0].Text != line {
			t.Errorf("%s: %+v %v", line, f, err)
		}
	}
}

// With the entry deny NETCONF, the non-RPC services entryServices
// names and every ssh option pass; J-Web, JET/gRPC and xnm-ssh, which no lab
// cell measured the deny closing, still fail wherever they are written
// (decision 44 ruling 6). A group line is refused as without it. Without the
// entry deny NETCONF is forbidden, with it it is not.
func TestCheckServicesUnderTheEntryDeny(t *testing.T) {
	for entry, forbidden := range map[bool]bool{false: true, true: false} {
		set, ok := junosSet(entry)
		if !ok || NetconfForbidden(set["juniper_junos"]) != forbidden || !RPCServicesChecked(set["juniper_junos"]) {
			t.Errorf("%s: NetconfForbidden is not %v, or the check does not run", entryName(entry), forbidden)
		}
	}
	d := junosProjected(BitDeliveryUserPermissions)
	d.RPCEntryDenies = []string{"junoscript **", "op **"}
	clean := "set version 23.4R2-S2.1\nset system services ssh\nset system services netconf ssh\n" +
		"set system services netconf rfc-compliant\nset system services dhcp-local-server group g\n" +
		"set system services ftp\nset system services ssh sftp-server\nset system services ssh tcp-forwarding\n"
	if f, err := CheckServices(d, []byte(clean)); len(f) != 0 || err != nil {
		t.Fatalf("clean: %+v %v", f, err)
	}
	for _, line := range []string{
		"set system services web-management https interface fxp0",
		"set system services extension-service request-response grpc",
		"set system extension-service application file a.py",
		"set system services xnm-ssh",
		"set logical-systems ls1 system services Web-Management http",
	} {
		f, err := CheckServices(d, []byte(clean+line+"\n"))
		if err != nil || len(f) != 1 || f[0].Line != 9 || f[0].Text != line || !strings.Contains(f[0].Says, "hasn't confirmed") {
			t.Errorf("%s: %+v %v", line, f, err)
		}
	}
	for _, bad := range []string{"set groups g system services netconf ssh", "set apply-groups g"} {
		if _, err := CheckServices(d, []byte(clean+bad+"\n")); err == nil ||
			!strings.HasPrefix(err.Error(), "line 9 ") || !strings.Contains(err.Error(), ConfigCapture) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// A trailing carriage return is a line ending, so a CRLF capture reads as the
// same capture; one anywhere else is refused. The lab's fixtures, once the
// command's echo, the redactor's line and the prompt are dropped, are read
// without a refusal.
func TestCheckServicesReadsCRLFAndTheL57Captures(t *testing.T) {
	d := junosProjected(BitDeliveryLocalUserName)
	clean := "set version 23.4R2-S2.1\r\nset system services ssh\r\nset system host-name srx1\r\n"
	if f, err := CheckServices(d, []byte(clean)); len(f) != 0 || err != nil {
		t.Errorf("crlf: %+v %v", f, err)
	}
	if _, err := CheckServices(d, []byte(clean+"set system host-name a\rset system services netconf ssh\r\n")); err == nil ||
		!strings.HasPrefix(err.Error(), "line 4 ") {
		t.Errorf("a mid-line carriage return: %v", err)
	}
	if _, err := CheckServices(d, []byte("set version 1\r\r\nset system services ssh\r\n")); err == nil ||
		!strings.HasPrefix(err.Error(), "line 1 ") {
		t.Errorf("a doubled carriage return: %v", err)
	}
	files, _ := filepath.Glob("testdata/l57-*.set")
	if len(files) != 2 {
		t.Fatalf("want the two L57 captures, got %q", files)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var kept []string
		for _, l := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(l, "set ") || strings.HasPrefix(l, "deactivate ") || strings.HasPrefix(l, "protect ") {
				kept = append(kept, l)
			}
		}
		if _, err := CheckServices(d, []byte(strings.Join(kept, "\n"))); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// A value spelled apply-groups is refused as a group sign; the message names
// that word and says to rename the value, since re-capturing does not help
// that device and display set prints a one-word value bare, so quoting it does
// nothing. It also tells an operator who did capture with `display
// inheritance` to remove a switched-off application and capture again (review
// M4).
func TestCheckServicesRefusalNamesAValueSpelledApplyGroups(t *testing.T) {
	d := junosProjected(BitDeliveryLocalUserName)
	_, err := CheckServices(d, []byte("set version 1\nset snmp location apply-groups\n"))
	if err == nil || !strings.Contains(err.Error(), "spelled apply-groups") ||
		!strings.Contains(err.Error(), "unprotect it and remove it") ||
		!strings.Contains(err.Error(), "rename it") || strings.Contains(err.Error(), "quote") ||
		!strings.Contains(err.Error(), "remove that application") || !strings.Contains(err.Error(), "then capture again") {
		t.Errorf("%v", err)
	}
}

// With the entry deny the services check is an allowlist (decision 44 ruling 6;
// plan 9b1 controller ruling 6): `netconf`, `ssh` and `telnet` pass with any
// statement beneath them, and so do the non-RPC services entryServices names.
// Any other statement under `system services` fails, naming the statement:
// `service-deployment`, which speaks the JUNOScript XML API, and a name no
// release has alike. A word that runs RPCs still fails wherever it is written,
// with the entry deny's reason.
func TestCheckServicesAllowlistUnderTheEntryDeny(t *testing.T) {
	set, ok := junosSet(true)
	if !ok || len(set["juniper_junos"].RPCEntryDenies) == 0 {
		t.Fatal("the shipped juniper_junos sends no entry deny")
	}
	d := set["juniper_junos"]
	const version = "set version 23.4R2-S2.1\n"
	for _, line := range []string{
		"set system services netconf ssh port 830",
		"set system services netconf traceoptions file nc",
		"set system services ssh authorized-keys-command /bin/x",
		"set system services telnet connection-limit 5",
		"set system services database-replication",
		"set system services dhcp pool 192.0.2.0/24",
		"set system services dhcp-local-server group g interface ge-0/0/0.0",
		"set system services dns dns-proxy",
		"set system services dynamic-dns client a.example.com",
		"set system services finger",
		"set system services ftp",
		"set system services static-subscribers group g",
		"set system services subscriber-management enable",
		"set system services subscriber-management-helper",
		"set logical-systems ls1 system services dhcp-local-server group g",
	} {
		if f, err := CheckServices(d, []byte(version+line+"\n")); len(f) != 0 || err != nil {
			t.Errorf("%s: %+v %v", line, f, err)
		}
	}
	for _, line := range []string{
		"set system services service-deployment servers 192.0.2.1 port 3333",
		"set system services service-deployment",
		"set system services outbound-https client c",
		"set system services grpc-tunnel",
		"set system services webapi http",
		"set system services flow-tap-dtcp ssh",
		"set system services tftp-server",
		"set system services no-such-service",
		"set system services dhcp-foo",
		"set system services ftpx",
		"set system services subscriber-management-helperx",
		`set system services "dns proxy"`,
		"set logical-systems ls1 system services service-deployment",
		"set tenants t1 system services service-deployment",
	} {
		f, err := CheckServices(d, []byte(version+line+"\n"))
		if err != nil || len(f) != 1 || f[0].Line != 2 || f[0].Text != line || !strings.Contains(f[0].Says, "doesn't know whether") ||
			strings.Contains(f[0].Says, "hasn't confirmed") {
			t.Errorf("%s: %+v %v", line, f, err)
		}
	}
	for _, line := range []string{"set system services web-management http", "set services web-management control"} {
		f, err := CheckServices(d, []byte(version+line+"\n"))
		if err != nil || len(f) != 1 || f[0].Text != line || !strings.Contains(f[0].Says, "hasn't confirmed") {
			t.Errorf("%s: %+v %v", line, f, err)
		}
	}
}

// Every service the lab's devices run passes with the entry deny. The L57
// fixtures are the inherited captures of both lab nodes
// (tests/lab/results/L57-juniper_*.md), whose `system services` are
// tests/lab/configs/vjunos-startup.conf's `netconf ssh` and the lab's `ssh
// root-login allow`; Task 9 regenerates them from the devices. A fixture
// also holds the command's echo and the prompt, and ends each line in a
// carriage return, so only its statement lines are read, trimmed.
func TestCheckServicesPassesTheLabsServices(t *testing.T) {
	set, _ := junosSet(true)
	files, _ := filepath.Glob("testdata/l57-*.set")
	if len(files) != 2 {
		t.Fatalf("want the two L57 captures, got %q", files)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		services := map[string]bool{}
		for _, ln := range strings.Split(string(raw), "\n") {
			ln = strings.TrimRight(ln, "\r")
			if !strings.HasPrefix(ln, "set ") && !strings.HasPrefix(ln, "deactivate ") && !strings.HasPrefix(ln, "protect ") {
				continue
			}
			lines = append(lines, ln)
			if rest, ok := strings.CutPrefix(ln, "set system services "); ok {
				services[strings.Fields(rest)[0]] = true
			}
		}
		if !services["netconf"] || !services["ssh"] {
			t.Errorf("%s: the capture's services are %v, not the lab's netconf and ssh: read the fixture", f, services)
		}
		findings, err := CheckServices(set["juniper_junos"], []byte(strings.Join(lines, "\n")))
		if err != nil || len(findings) != 0 {
			t.Errorf("%s: %+v %v", f, findings, err)
		}
	}
}

// A routing instance is stripped from a path like a logical system or tenant,
// in any order, so a service under one is judged as at the top level, under
// both adapters (review M3; fail closed).
func TestCheckServicesReadsRoutingInstances(t *testing.T) {
	const version = "set version 23.4R2-S2.1\n"
	d12, _ := junosSet(true)
	d11, _ := junosSet(false)
	for _, line := range []string{
		"set routing-instances ri1 system services netconf ssh",
		"set routing-instances ri1 system services dhcp-local-server group g",
		"set logical-systems ls1 routing-instances ri1 system services ssh",
	} {
		if f, err := CheckServices(d12["juniper_junos"], []byte(version+line+"\n")); len(f) != 0 || err != nil {
			t.Errorf("with the entry deny %s: %+v %v", line, f, err)
		}
	}
	for _, line := range []string{
		"set routing-instances ri1 system services service-deployment",
		"set logical-systems ls1 routing-instances ri1 system services service-deployment",
		"set routing-instances ri1 logical-systems ls1 system services service-deployment",
		"set tenants t1 routing-instances ri1 logical-systems ls1 system services service-deployment",
		"set routing-instances ri1 system services web-management http",
	} {
		f, err := CheckServices(d12["juniper_junos"], []byte(version+line+"\n"))
		if err != nil || len(f) != 1 || f[0].Line != 2 || f[0].Text != line {
			t.Errorf("with the entry deny %s: %+v %v", line, f, err)
		}
	}
	for _, line := range []string{
		"set routing-instances ri1 system services dhcp-local-server",
		"set routing-instances ri1 system services netconf ssh",
		"set logical-systems ls1 routing-instances ri1 system services dhcp-local-server",
	} {
		f, err := CheckServices(d11["juniper_junos"], []byte(version+line+"\n"))
		if err != nil || len(f) != 1 || f[0].Line != 2 || f[0].Text != line {
			t.Errorf("without the entry deny %s: %+v %v", line, f, err)
		}
	}
	capture := []byte(version + "set routing-instances ri1 system services ssh root-login deny\n")
	if f, err := CheckServices(d11["juniper_junos"], capture); len(f) != 0 || err != nil {
		t.Errorf("without the entry deny, ssh under a routing instance: %+v %v", f, err)
	}
}

// specJargon is wording an operator reading a finding cannot act on: the
// spec's and the lab's own vocabulary (the owner, 2026-12-18).
var specJargon = []string{"lab cell", "project", "entry deny", "RPC", "decision ", "set 1.", "pin a set", "bind",
	"subject at", "—"}

// Each services finding says, in the operator's words, which service is on,
// why it matters and what to do, naming the service it found (the owner,
// 2026-12-18): "REST is turned on. port49 hasn't confirmed that its
// restrictions apply over REST, so a restricted user might get around them
// there. Turn REST off."
func TestCheckServicesFindingsArePlain(t *testing.T) {
	const version = "set version 23.4R2-S2.1\n"
	d11 := junosProjected(BitDeliveryLocalUserName)
	d12 := junosProjected(BitDeliveryUserPermissions)
	d12.RPCEntryDenies = []string{"junoscript **", "op **"}
	for _, c := range []struct {
		d    Dialect
		line string
		want []string
	}{
		{d11, "set system services netconf ssh", []string{"NETCONF is turned on. port49's command denies don't apply " +
			"there, so a restricted user can run what a deny should have stopped, within their login class's " +
			"permissions.", "manage the device over SSH, then turn NETCONF off by deleting it"}},
		{d11, "set system services rest http", []string{"REST is turned on.", "might get around", "turn REST off"}},
		{d11, "set system services frobnicate", []string{"`frobnicate` is turned on.", "turn `frobnicate` off"}},
		{d11, "set system services ssh sftp-server", []string{"SSH option `sftp-server` is on.",
			"Delete that option and leave SSH on", "no login you need depends on it"}},
		{d11, "set system services telnet frobnicate", []string{"Telnet option `frobnicate` is on.",
			"Delete that option and leave Telnet on"}},
		{d11, `set system services ssh "a b"`, []string{"The SSH option on this line is on."}},
		{d11, `set system services "dns proxy"`, []string{"The service on this line is turned on."}},
		{d11, "set system services Hiddenéx", []string{"The service on this line is turned on."}},
		{d12, "set system services web-management https", []string{"J-Web (`web-management`) is turned on. port49 " +
			"hasn't confirmed that its restrictions apply over J-Web, so a restricted user might get around them " +
			"there. Check that you can manage the device over SSH, then turn J-Web off by deleting it: a " +
			"deactivated service still counts."}},
		{d12, "set system services xnm-ssh", []string{"The XML API over SSH (`xnm-ssh`) is turned on.",
			"turn the XML API over SSH off"}},
		{d12, "set system services service-deployment", []string{"`service-deployment` is turned on",
			"doesn't know whether", "turn it off", "add it to the allowed list"}},
	} {
		f, err := CheckServices(c.d, []byte(version+c.line+"\n"))
		if err != nil || len(f) != 1 {
			t.Errorf("%s: %+v %v", c.line, f, err)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(f[0].Says, w) {
				t.Errorf("%s: %q lacks %q", c.line, f[0].Says, w)
			}
		}
		for _, j := range specJargon {
			if strings.Contains(f[0].Says, j) {
				t.Errorf("%s: %q says %q", c.line, f[0].Says, j)
			}
		}
	}
}

// A line outside `system services` is matched only by a word in it, which may
// be a name the operator chose: a firewall filter or a user named rest. The
// finding says what it saw and gives the advice for each case, never that the
// service is on or that the line must go (review I2).
func TestCheckServicesSaysWhatAMatchedWordMightBe(t *testing.T) {
	for entry, word := range map[bool][]string{
		false: {"rest", "web-management"},
		true:  {"web-management"},
	} {
		set := entryName(entry)
		s, _ := junosSet(entry)
		for _, w := range word {
			for _, line := range []string{
				"set firewall family inet filter " + w + " term a then reject",
				"set system login user " + w + " class p49-remote",
				"set services " + w + " control",
			} {
				f, err := CheckServices(s["juniper_junos"], []byte("set version 1\n"+line+"\n"))
				if err != nil || len(f) != 1 {
					t.Errorf("%s %s: %+v %v", set, line, f, err)
					continue
				}
				says := f[0].Says
				if !strings.HasPrefix(says, "This line contains the word `"+w+"`, which can turn on ") ||
					!strings.Contains(says, "If it is only a name you chose, rename it") {
					t.Errorf("%s %s: %q", set, line, says)
				}
				for _, no := range []string{"Remove it", "is turned on", "is configured"} {
					if strings.Contains(says, no) {
						t.Errorf("%s %s: %q says %q", set, line, says, no)
					}
				}
			}
		}
	}
}

// A service or option the check allows, spelled with capitals Junos never
// prints, still fails: the capture was edited. The finding says to capture
// again, and never to turn the operator's own SSH off (review I3).
func TestCheckServicesSaysACapitalizedServiceWasEdited(t *testing.T) {
	for entry, lines := range map[bool][]string{
		false: {"SSH", "Telnet connection-limit 5", "ssh Root-Login deny"},
		true:  {"SSH", "TELNET", "REST http", "Netconf ssh", "DNS"},
	} {
		set := entryName(entry)
		s, _ := junosSet(entry)
		for _, l := range lines {
			line := "set system services " + l
			f, err := CheckServices(s["juniper_junos"], []byte("set version 1\n"+line+"\n"))
			if err != nil || len(f) != 1 {
				t.Errorf("%s %s: %+v %v", set, line, f, err)
				continue
			}
			says := f[0].Says
			if !strings.Contains(says, "so this capture was edited") || !strings.Contains(says, ConfigCapture) ||
				strings.Contains(says, "off") || strings.Contains(strings.ToLower(says), "delet") {
				t.Errorf("%s %s: %q", set, line, says)
			}
		}
	}
}

// Without the entry deny the five services it closes get a second remedy, to take rpc_entry_denies out of the
// platforms: block; no other service does, since that would not pass it (review I4).
func TestCheckServicesOffersToTakeTheBlockOutOnlyWhereThatHelps(t *testing.T) {
	strict, _ := junosSet(false)
	shipped, _ := junosSet(true)
	for _, svc := range []string{"netconf", "rest", "xnm-clear-text", "xnm-ssl", "outbound-ssh", "xnm-ssh",
		"web-management", "extension-service", "dhcp-local-server", "ftp", "service-deployment"} {
		capture := []byte("set version 1\nset system services " + svc + "\n")
		f, err := CheckServices(strict["juniper_junos"], capture)
		if err != nil || len(f) != 1 {
			t.Errorf("%s: %+v %v", svc, f, err)
			continue
		}
		offers := strings.Contains(f[0].Says, "take rpc_entry_denies out of the platforms: block")
		want := slices.Contains([]string{"netconf", "rest", "xnm-clear-text", "xnm-ssl", "outbound-ssh"}, svc)
		if offers && !strings.Contains(f[0].Says, "Deploy the policy first, because the device is covered only after that") {
			t.Errorf("%s: does not say the policy must be deployed: %q", svc, f[0].Says)
		}
		if !strings.Contains(f[0].Says, "This policy sets rpc_entry_denies to [] for the platform, so only SSH and Telnet may be on.") ||
			strings.Contains(f[0].Says, "platform set") {
			t.Errorf("%s: does not say where the strict list comes from: %q", svc, f[0].Says)
		}
		if offers != want {
			t.Errorf("%s: offers to take the block out %v, want %v: %q", svc, offers, want, f[0].Says)
		}
		if after, err := CheckServices(shipped["juniper_junos"], capture); offers && (err != nil || len(after) != 0) {
			t.Errorf("%s: offered the shipped adapter, which does not pass it: %+v %v", svc, after, err)
		}
	}
}

// The four pass in every form a capture may write them, under both sets that
// send the deny, and none hides a group line (review M7).
func TestCheckServicesPassesTheFourInEveryForm(t *testing.T) {
	for _, set := range []string{"the shipped adapter"} {
		s, _ := junosSet(true)
		d := s["juniper_junos"]
		for _, line := range []string{
			"set tenants t1 system services rest http",
			`set system services "rest" http`,
			"set SYSTEM SERVICES rest http",
			"set  system\tservices   xnm-ssl",
			"deactivate system services outbound-ssh",
			"set system services rest http\ndeactivate system services rest",
		} {
			if f, err := CheckServices(d, []byte("set version 1\n"+line+"\n")); len(f) != 0 || err != nil {
				t.Errorf("%s %q: %+v %v", set, line, f, err)
			}
		}
		if _, err := CheckServices(d, []byte("set version 1\nset system services rest http\nset apply-groups g\n")); err == nil ||
			!strings.HasPrefix(err.Error(), "line 3 ") {
			t.Errorf("%s: a group line beside rest: %v", set, err)
		}
	}
}

// A refusal of the capture says why the line cannot be read and what to
// capture instead, in the operator's words.
func TestCheckServicesRefusalsArePlain(t *testing.T) {
	d := junosProjected(BitDeliveryLocalUserName)
	const clean = "set version 23.4R2-S2.1\n"
	for bad, want := range map[string]string{
		"set system services telnet\vnetconf": "has a character a set-form line never has",
		"set system services \"netconf":       "has a quote that doesn't open or close where a word does",
		"netconf { ssh; }":                    "isn't a set, deactivate or protect statement",
		"set apply-groups g":                  "looks like it defines or applies a configuration group",
	} {
		_, err := CheckServices(d, []byte(clean+bad+"\n"))
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "Capture the") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := CheckServices(d, []byte("set system services ssh\n")); err == nil ||
		!strings.Contains(err.Error(), "looks like only part of the configuration") {
		t.Errorf("no version line: %v", err)
	}
}

// junosSet is the newest set, with juniper_junos's entry deny taken out where entryDeny is false: the adapter a policy
// gets from a platforms: block that sets rpc_entry_denies to [].
func junosSet(entryDeny bool) (map[string]Dialect, bool) {
	set, ok := Set(DefaultSet)
	if ok && !entryDeny {
		d := set["juniper_junos"]
		d.RPCEntryDenies = nil
		set["juniper_junos"] = d
	}
	return set, ok
}

// entryName says which adapter a case is on.
func entryName(entryDeny bool) string {
	if entryDeny {
		return "with the entry deny"
	}
	return "without the entry deny"
}
