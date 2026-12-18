package deviceaaa

import (
	"slices"
	"strings"
	"testing"
)

// measuredLines is every command line of each reference file that has an order, in order, with its indentation and its
// placeholders, written out. The order was measured on routers (tests/lab, L98: the cells D and F, and the stop pass
// TestL98StopPass over plain TCP): the last line turns command authorization on, so a line after it is refused to a break-glass
// session while port49 is deciding, and the default lists, the console block and the enable line sit where the stop pass showed a
// paste that breaks off leaves a way in. A sort by a table cannot see a line that moves inside its group (the console's own
// `aaa authorization console` ahead of its block, the default exec list ahead of the login list), a line that is missing or one
// that was added; this list can. The TLS files carry the same order after their TLS setup lines, which were not measured.
//
// Change a list only with the file, and run the L98 lab tests again for it: TestL98 on each image, and TestL98StopPass.
var measuredLines = map[string][]string{
	"cisco_iosxe/tcp": {
		"aaa new-model",
		"tacacs server port49-1",
		" address ipv4 <PORT49_1>",
		" key 0 <KEY>",
		" timeout 5",
		"tacacs server port49-2",
		" address ipv4 <PORT49_2>",
		" key 0 <KEY>",
		" timeout 5",
		"aaa group server tacacs+ port49",
		" server name port49-1",
		" server name port49-2",
		" ip vrf forwarding <MGMT_VRF>",
		" ip tacacs source-interface <SOURCE_INTERFACE>",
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
		"aaa authorization console",
		"aaa authentication login default group port49 local",
		"aaa authorization exec default group port49 local",
		"aaa authentication enable default group port49",
		"aaa accounting exec default start-stop group port49",
		"aaa accounting commands 1 default start-stop group port49",
		"aaa accounting commands 7 default start-stop group port49",
		"aaa accounting commands 15 default start-stop group port49",
		"aaa authorization commands 1 default group port49 local",
		"aaa authorization commands 7 default group port49 local",
		"privilege exec level 7 clear counters",
		"aaa authorization config-commands",
		"aaa authorization commands 15 default group port49 local",
	},
	"arista_eos/tcp": {
		"ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>",
		"tacacs-server host <PORT49_1> vrf <MGMT_VRF> key 0 <KEY>",
		"tacacs-server host <PORT49_2> vrf <MGMT_VRF> key 0 <KEY>",
		"aaa group server tacacs+ port49",
		"   server <PORT49_1> vrf <MGMT_VRF>",
		"   server <PORT49_2> vrf <MGMT_VRF>",
		"aaa authentication login default group port49 local",
		"aaa authorization exec default group port49 local",
		"aaa authentication enable default group port49",
		"aaa accounting exec default start-stop group port49",
		"aaa accounting commands all default start-stop group port49",
		"aaa authorization commands all default group port49 local",
	},
	"cisco_iosxe/tls": {
		"aaa new-model",
		"crypto pki trustpoint port49-root",
		" enrollment terminal",
		"crypto pki trustpoint <CERT_ID>",
		" enrollment terminal pem",
		" subject-name CN=<SERVER_NAME>",
		" serial-number none",
		" ip-address none",
		" eckeypair <CERT_ID>",
		" chain-validation continue port49-root",
		"tacacs server port49-1",
		" address ipv4 <PORT49_1>",
		" tls port <TLS_PORT>",
		" tls trustpoint client <CERT_ID>",
		" tls trustpoint server port49-root",
		" tls ip vrf forwarding <MGMT_VRF>",
		" tls ip tacacs source-interface <SOURCE_INTERFACE>",
		" single-connection",
		"tacacs server port49-2",
		" address ipv4 <PORT49_2>",
		" tls port <TLS_PORT>",
		" tls trustpoint client <CERT_ID>",
		" tls trustpoint server port49-root",
		" tls ip vrf forwarding <MGMT_VRF>",
		" tls ip tacacs source-interface <SOURCE_INTERFACE>",
		" single-connection",
		"aaa group server tacacs+ port49",
		" server name port49-1",
		" server name port49-2",
		" ip vrf forwarding <MGMT_VRF>",
		" ip tacacs source-interface <SOURCE_INTERFACE>",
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
		"aaa authorization console",
		"aaa authentication login default group port49 local",
		"aaa authorization exec default group port49 local",
		"aaa authentication enable default group port49",
		"aaa accounting exec default start-stop group port49",
		"aaa accounting commands 1 default start-stop group port49",
		"aaa accounting commands 7 default start-stop group port49",
		"aaa accounting commands 15 default start-stop group port49",
		"aaa authorization commands 1 default group port49 local",
		"aaa authorization commands 7 default group port49 local",
		"privilege exec level 7 clear counters",
		"aaa authorization config-commands",
		"aaa authorization commands 15 default group port49 local",
	},
	"arista_eos/tls": {
		"management security",
		"   ssl profile port49-tacacs",
		"      certificate <CERT_ID>.crt key <CERT_ID>.key",
		"      chain certificate port49-intermediate.crt",
		"      trust certificate port49-root.crt",
		"ip tacacs vrf <MGMT_VRF> source-interface <SOURCE_INTERFACE>",
		"tacacs-server tls ssl-profile port49-tacacs",
		"tacacs-server host <PORT49_1> tls vrf <MGMT_VRF> single-connection port <TLS_PORT>",
		"tacacs-server host <PORT49_2> tls vrf <MGMT_VRF> single-connection port <TLS_PORT>",
		"aaa group server tacacs+ port49",
		"   server <PORT49_1> tls vrf <MGMT_VRF> port <TLS_PORT>",
		"   server <PORT49_2> tls vrf <MGMT_VRF> port <TLS_PORT>",
		"aaa authentication login default group port49 local",
		"aaa authorization exec default group port49 local",
		"aaa authentication enable default group port49",
		"aaa accounting exec default start-stop group port49",
		"aaa accounting commands all default start-stop group port49",
		"aaa authorization commands all default group port49 local",
	},
}

func TestTheFilesAreTheMeasuredLinesInTheMeasuredOrder(t *testing.T) {
	for key, want := range measuredLines {
		name, transport, _ := strings.Cut(key, "/")
		got := commands(t, name, transport, ".cfg")
		if slices.Equal(got, want) {
			continue
		}
		i := 0
		for i < len(got) && i < len(want) && got[i] == want[i] {
			i++
		}
		line := func(s []string) string {
			if i < len(s) {
				return "\"" + s[i] + "\""
			}
			return "the end of the file"
		}
		t.Errorf("%s: the file's lines are not the ones in measuredLines: they differ at line %d, where the file has %s and the measured list has %s (%d lines in the file, %d in the list). "+
			"The order was measured on a router (tests/lab L98): change the file and this list together and run TestL98 on each image and TestL98StopPass again.",
			key, i+1, line(got), line(want), len(got), len(want))
	}
	for _, name := range []string{"cisco_iosxe", "arista_eos"} {
		if !strings.Contains(flat(raw(t, name, "tls", ".cfg")), "This order was measured over plain TCP only") {
			t.Errorf("%s: the TLS file doesn't say that its order was measured over plain TCP only", name)
		}
	}
}
