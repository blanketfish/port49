//go:build lab

package lab

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// L110's parts that need no device. Every value is made at run time.

// fieldsOfLine is the words of the first line that starts, after its indentation, with prefix.
func fieldsOfLine(text, prefix string) []string {
	for _, ln := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), prefix) {
			return strings.Fields(ln)
		}
	}
	return nil
}

func testRestorer(t *testing.T) restorer {
	t.Helper()
	return restorer{TacacsKey: fixtureSecret(t), BreakglassUser: "breakglass", BreakglassPassword: fixtureSecret(t),
		BreakglassHash: "$6$" + fixtureSecret(t), Gen: randomValue}
}

func TestRestorePutsAValueInEveryMarkOnEachPlatform(t *testing.T) {
	r := testRestorer(t)
	keepKey := fixtureSecret(t) // the key that Oxidized leaves in on EOS
	for _, c := range []struct {
		name, backup string
		found        map[string]int
		check        func(t *testing.T, restored string)
	}{
		{"eos", "hostname leaf1\nusername breakglass privilege 15 role network-admin secret sha512 <secret hidden>\nusername ops privilege 15 secret sha512 <secret hidden>\ntacacs-server host 172.100.100.1 key 7 " + keepKey + "\n",
			map[string]int{"local_password": 2}, func(t *testing.T, restored string) {
				if !strings.Contains(restored, "role network-admin secret 0 "+r.BreakglassPassword+"\n") {
					t.Error("the break-glass account did not get its password back")
				}
				if !strings.Contains(restored, "key 7 "+keepKey) {
					t.Error("a key that the backup holds was changed")
				}
			}},
		{"nxos", "hostname nx1\nusername breakglass password <secret hidden> role network-admin\ntacacs-server host 172.100.100.1 key 7 <secret hidden>\nsnmp-server community <configuration removed> ro\n",
			map[string]int{"local_password": 1, "tacacs_radius_key": 1, "snmp_secret": 1}, func(t *testing.T, restored string) {
				if !strings.Contains(restored, "password 0 "+r.BreakglassPassword+" role network-admin") {
					t.Error("the words after the password were lost")
				}
				if f := fieldsOfLine(restored, "tacacs-server host"); len(f) < 3 || f[len(f)-2] != "0" || f[len(f)-1] != r.TacacsKey {
					t.Error("the TACACS+ key is not the one port49 has")
				}
			}},
		{"iosxe", "hostname xe1\nusername breakglass privilege 15 secret 9 <secret hidden>\nenable secret 9 <secret hidden>\ntacacs server port49-host\n address ipv4 172.100.100.1\n key 7 <secret hidden>\n",
			map[string]int{"local_password": 1, "enable_or_root_password": 1, "tacacs_radius_key": 1}, func(t *testing.T, restored string) {
				if f := fieldsOfLine(restored, "key"); len(f) != 3 || f[1] != "0" || f[2] != r.TacacsKey {
					t.Error("the key under `tacacs server` is not the one port49 has")
				}
				if !strings.Contains(restored, "enable secret 0 ") {
					t.Error("the enable secret was not written again")
				}
			}},
		{"junos", "system {\n    host-name srx1;\n    root-authentication {\n        encrypted-password /* SECRET-DATA */;\n    }\n    login {\n        user breakglass {\n            authentication {\n                encrypted-password /* SECRET-DATA */;\n            }\n        }\n        user ops {\n            authentication {\n                encrypted-password /* SECRET-DATA */;\n            }\n        }\n    }\n    tacplus-server {\n        172.100.100.1 {\n            routing-instance mgmt_junos;\n        }\n    }\n    accounting {\n        destination {\n            tacplus {\n                server {\n                    172.100.100.1 {\n                        routing-instance mgmt_junos;\n                    }\n                }\n            }\n        }\n    }\n}\n",
			map[string]int{"enable_or_root_password": 1, "local_password": 2}, func(t *testing.T, restored string) {
				if strings.Count(restored, `secret "`+r.TacacsKey+`";`) != 2 {
					t.Errorf("the two TACACS+ secrets were not added: %d", strings.Count(restored, `secret "`+r.TacacsKey+`";`))
				}
				if !strings.Contains(restored, `encrypted-password "`+r.BreakglassHash+`";`) {
					t.Error("the break-glass account did not get its hash back")
				}
				if strings.Count(restored, `encrypted-password "$6$`) != 3 {
					t.Error("not every password got a value")
				}
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			restored, rep := restoreFromBackup(c.backup, r)
			if anyRestoreMark.MatchString(restored) {
				t.Errorf("a mark is left:\n%s", maskRestoreValues(restored, rep.Values))
			}
			for k, n := range c.found {
				if rep.Found[k] != n || rep.Put[k] != n || rep.Left[k] != 0 {
					t.Errorf("kind %s: found %d, put %d, left %d, want %d", k, rep.Found[k], rep.Put[k], rep.Left[k], n)
				}
			}
			if c.name == "junos" && rep.Added["tacacs_radius_key"] != 2 {
				t.Errorf("added %v", rep.Added)
			}
			c.check(t, restored)
			// nothing a note says holds a value
			said := restoreSentence(rep) + maskRestoreValues(restored, rep.Values)
			for _, v := range rep.Values {
				if strings.Contains(said, v) {
					t.Errorf("a value is in what a note may say")
				}
			}
		})
	}
}

func TestAMarkTheRulesDoNotKnowStaysAndIsCounted(t *testing.T) {
	r := testRestorer(t)
	restored, rep := restoreFromBackup("hostname a\nfoo bar <secret hidden>\n", r)
	if !strings.Contains(restored, "<secret hidden>") || rep.Left["unknown"] != 1 || rep.Found["unknown"] != 1 {
		t.Errorf("an unknown mark: left %v found %v", rep.Left, rep.Found)
	}
	if got := restoreSentence(rep); !strings.Contains(got, "still marked: unknown 1") {
		t.Errorf("the sentence: %q", got)
	}
}

func TestMaskingHidesEveryValueAndTheWordsAroundOne(t *testing.T) {
	v := fixtureSecret(t)
	got := maskRestoreValues("% Invalid input: username a secret 0 "+v+" role x\nmore: "+v, []string{v})
	if strings.Contains(got, v) {
		t.Errorf("the value is still there: %s", got)
	}
}

func TestTwoRunningConfigsAreComparedByLineAndSecretsByKind(t *testing.T) {
	v1, v2 := fixtureSecret(t), fixtureSecret(t)
	before := "hostname leaf1\ninterface Management1\n   description oob\nusername a secret sha512 " + v1 + "\ntacacs-server host 172.100.100.1 key 7 " + v1 + "\n"
	same := "hostname leaf1\ninterface Management1\n   description oob\nusername a secret sha512 " + v2 + "\ntacacs-server host 172.100.100.1 key 7 " + v2 + "\n"
	if d := diffRunning(before, same); d.Differ != 0 || len(d.SecretMissing) != 0 || len(d.SecretAdded) != 0 {
		t.Errorf("only the values differ: %+v", d)
	}
	other := "hostname restoretest\ninterface Management1\n   description oob\nusername a secret sha512 " + v2 + "\n"
	d := diffRunning(before, other)
	if d.Differ != 2 || d.SecretMissing["tacacs_radius_key"] != 1 || len(d.SecretAdded) != 0 {
		t.Errorf("a changed hostname and a lost key: %+v", d)
	}
}

func TestThePageIsComparedWithWhatWasLost(t *testing.T) {
	v := fixtureSecret(t)
	running := "hostname a\nusername a secret sha512 " + v + "\nsnmp-server community " + v + " ro\ntacacs-server host 1.1.1.1 key 7 " + v + "\n"
	backup := "hostname a\nusername a secret sha512 <secret hidden>\nsnmp-server community <configuration removed> ro\ntacacs-server host 1.1.1.1 key 7 " + v + "\n"
	lost := lostKinds(running, backup)
	if !slices.Equal(lost, []string{"local_password", "snmp_secret"}) {
		t.Fatalf("lost %v", lost)
	}
	notNamed, namedNotLost := pageGaps("arista_eos", lost)
	if !slices.Equal(notNamed, []string{"snmp_secret"}) || len(namedNotLost) != 0 {
		t.Errorf("EOS: not named %v, named and not lost %v", notNamed, namedNotLost)
	}
	_, namedNotLost = pageGaps("cisco_nxos", lost)
	if !slices.Equal(namedNotLost, []string{"tacacs_radius_key"}) {
		t.Errorf("NX-OS: named and not lost %v", namedNotLost)
	}
}

func TestTheRestoredFileIsServedToTheDeviceAloneAndNotWithoutEnd(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "x")
	if err := os.WriteFile(file, []byte("restored\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	get := func(url string) (int, string) {
		resp, err := http.Get(url)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// from someone who is not the device
	s, err := serveOnce("127.0.0.1", "127.0.0.9", "/l110.restore", file)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := get(s.URL); code != http.StatusNotFound {
		t.Errorf("a stranger got %d", code)
	}
	s.Close()
	// from the device: once
	s, err = serveOnce("127.0.0.1", "127.0.0.1", "/l110.restore", file)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if code, body := get(s.URL); code != 200 || body != "restored\n" {
		t.Errorf("the device got %d %q", code, body)
	}
	<-s.Done
	get(s.URL)
	get(s.URL)
	if code, _ := get(s.URL); code == 200 {
		t.Error("the file was served a fourth time")
	}
	_ = fmt.Sprint()
}

// ethernetPacket is a captured Ethernet/IPv4 packet: TCP with the ports, or UDP when udp is set.
func ethernetPacket(src, dst uint16, udp bool) []byte {
	p := make([]byte, 14+20+20)
	p[12], p[13] = 0x08, 0x00
	ip := p[14:]
	ip[0] = 0x45
	if udp {
		ip[9] = 17
	} else {
		ip[9] = 6
	}
	copy(ip[12:16], []byte{172, 100, 100, 1})
	copy(ip[16:20], []byte{172, 100, 100, 11})
	tcp := ip[20:]
	tcp[0], tcp[1], tcp[2], tcp[3] = byte(src>>8), byte(src), byte(dst>>8), byte(dst)
	tcp[12] = 5 << 4
	return p
}

func pcapOf(packets ...[]byte) []byte {
	h := make([]byte, 24)
	copy(h, []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0})
	h[16], h[17] = 0xff, 0xff
	h[20] = 1 // Ethernet
	out := h
	for _, p := range packets {
		rh := make([]byte, 16)
		rh[8], rh[12] = byte(len(p)), byte(len(p))
		out = append(out, rh...)
		out = append(out, p...)
	}
	return out
}

func TestL110CaptureFilterIsOnlyPort49(t *testing.T) {
	if l110CaptureFilter != "tcp port 49" {
		t.Errorf("filter %q, want exactly %q", l110CaptureFilter, "tcp port 49")
	}
	if strings.Contains(l110CaptureFilter, " or ") || strings.Contains(l110CaptureFilter, "300") {
		t.Errorf("filter %q takes more than port 49", l110CaptureFilter)
	}
	if !strings.Contains(l110NotRecorded, "not recorded") || !strings.Contains(l110NotRecorded, "HTTP") {
		t.Errorf("the note does not say that the transfer is not recorded and why: %q", l110NotRecorded)
	}
}

func TestPacketsOutsidePortCountsByHeader(t *testing.T) {
	ok := pcapOf(ethernetPacket(40000, 49, false), ethernetPacket(49, 40000, false))
	if n, err := packetsOutsidePort(ok, 49); err != nil || n != 0 {
		t.Errorf("only port 49: %d, %v", n, err)
	}
	mixed := pcapOf(ethernetPacket(40000, 49, false), ethernetPacket(8080, 40001, false), ethernetPacket(49, 49, true)[:20], ethernetPacket(40000, 49, true))
	if n, err := packetsOutsidePort(mixed, 49); err != nil || n != 3 {
		t.Errorf("one port 49 packet and three others (another port, a short one, UDP): %d, %v", n, err)
	}
	if _, err := packetsOutsidePort([]byte("not a capture"), 49); err == nil {
		t.Error("a file that is not a capture is taken for one")
	}
}

func TestRefusedLinesHideTheValueWhateverFormTheDeviceEchoes(t *testing.T) {
	value, hash := fixtureSecret(t)+fixtureSecret(t), "$6$"+fixtureSecret(t)+fixtureSecret(t)+fixtureSecret(t)
	secrets := []string{value, hash}
	for name, reply := range map[string]string{
		"whole":          "% Invalid input detected at '^' marker: username a secret " + value,
		"nxos truncated": "% Invalid command at '^' marker near '" + value[:14] + "...'",
		"junos token":    "syntax error, expecting <data> near: " + hash[:20],
		"junos tail":     "error: unknown token ..." + hash[len(hash)-18:],
	} {
		count, shown := l110Refused(reply, secrets, 5)
		if count != 1 || len(shown) != 1 {
			t.Fatalf("%s: %d refused lines, want 1", name, count)
		}
		for _, frag := range []string{value[:12], value[len(value)-12:], hash[3:15], hash[len(hash)-12:]} {
			if strings.Contains(shown[0], frag) {
				t.Errorf("%s: a piece of a value is shown: %q", name, shown[0])
			}
		}
	}
}

func TestRunSecretsHoldTheHashToo(t *testing.T) {
	got := l110RunSecrets([]string{"v1"}, "pw", "key", "$6$hash")
	for _, w := range []string{"v1", "pw", "key", "$6$hash"} {
		if !slices.Contains(got, w) {
			t.Errorf("%q is not among the secrets", w)
		}
	}
	if got := l110RunSecrets(nil, "pw", "key", ""); slices.Contains(got, "") {
		t.Error("an empty string is among the secrets: it would hide everything")
	}
}

func TestLastPromptIsTheOneThatCameLast(t *testing.T) {
	hosts := []string{"eos1", l110Renamed}
	for tail, want := range map[string]string{
		"Total changes\r\neos1#":           "eos1#",
		"x\r\nl110restore#":                "l110restore#",
		"l110restore#show\r\n...\r\neos1#": "eos1#",
		"no prompt here":                   "",
	} {
		if got := lastPrompt(tail, hosts...); got != want {
			t.Errorf("%q: %q, want %q", tail, got, want)
		}
	}
}

func TestQuestionsAreAnsweredAsTheDeviceOffersThem(t *testing.T) {
	for last, want := range map[string]string{
		"Proceed? [y/n]":                         "y",
		"Do you want to continue (y/n)? [no]":    "y",
		"Destination filename [l110.restore]?":   "",
		"Overwrite the previous NVRAM [confirm]": "",
	} {
		if got := l110Reply(last); got != want {
			t.Errorf("%q answered %q, want %q", last, got, want)
		}
		found := false
		for _, q := range l110Questions {
			found = found || strings.Contains(last, q)
		}
		if !found {
			t.Errorf("%q is not taken for a question", last)
		}
	}
}

func TestHostNameIsChangedByTheRenameStepOnPromptPlatforms(t *testing.T) {
	for name, pf := range l110Platforms {
		has := false
		for _, ln := range pf.mutate {
			has = has || strings.Contains(ln, l110Renamed)
		}
		if has != strings.HasPrefix(name, "juniper") {
			t.Errorf("%s: the new host name is in a mutate line: %v; it belongs there on Junos only (the prompts of the others carry it)", name, has)
		}
	}
}

func TestJunosConfigTextDropsTheEchoAndThePromptOnly(t *testing.T) {
	out := "show configuration | no-more\r\n## Last commit: 2026-12-28 by x\r\nversion 23.4R2;\r\nsystem {\r\n    host-name vjunos1;\r\n}\r\n\r\nbreakglass@vjunos1> "
	got := junosConfigText(out)
	want := "## Last commit: 2026-12-28 by x\nversion 23.4R2;\nsystem {\n    host-name vjunos1;\n}\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if strings.TrimSpace(junosConfigText("show configuration\r\n\r\nbreakglass@vjunos1> ")) != "" {
		t.Error("a reply with nothing in it is taken for a configuration")
	}
}

func TestAReadErrorKeepsNoValue(t *testing.T) {
	value := fixtureSecret(t) + fixtureSecret(t)
	r := &l110Run{secrets: []string{value}}
	err := r.masked(fmt.Errorf("none of %q appeared on the console within 3m0s; what it said was:\nusername a secret %s\n%s", []string{"x"}, value, value[5:20]))
	if strings.Contains(err.Error(), value[:8]) || strings.Contains(err.Error(), value[5:20]) {
		t.Errorf("a value is in the error: %s", err)
	}
	if !strings.Contains(err.Error(), "none of") {
		t.Errorf("the error lost its cause: %s", err)
	}
}

func TestJunosCopyGoesThroughTheManagementInstanceFirst(t *testing.T) {
	cmds := l110Junos.copyCmds("http://h:1/" + l110File)
	if len(cmds) < 2 || !strings.Contains(cmds[0], "routing-instance mgmt_junos") || strings.Contains(cmds[1], "routing-instance") {
		t.Errorf("copy commands %q: the form through mgmt_junos goes first, the plain one after", cmds)
	}
}

func TestMaskLeavesOrdinaryWordsAlone(t *testing.T) {
	msg := "[edit system accounting destination] 'tacplus' Configure TACPLUS server at [system tacplus-server]; commit failed: (statements constraint check failed)"
	values := []string{fixtureSecret(t) + fixtureSecret(t), "$6$" + fixtureSecret(t) + fixtureSecret(t) + fixtureSecret(t), "commit failed check"}
	// a value made of ordinary words is hidden whole and in no piece
	if got := maskRestoreValues(msg, values[:2]); got != msg {
		t.Errorf("ordinary words changed: %q", got)
	}
	if got := maskRestoreValues("x commit failed check y", values[2:]); !strings.Contains(got, "<value>") {
		t.Errorf("a whole value is not hidden: %q", got)
	}
	if got := maskRestoreValues("the commit failed here", values[2:]); got != "the commit failed here" {
		t.Errorf("a piece of a word value is hidden: %q", got)
	}
}

func TestEveryPlatformCanGoBackToItsOwnConfiguration(t *testing.T) {
	for name, pf := range l110Platforms {
		if strings.HasPrefix(name, "juniper") {
			continue // the rescue configuration
		}
		if pf.saveCmd == "" || pf.rollbackCmd == "" || pf.dropSaved == "" {
			t.Errorf("%s: no way to keep the device's own configuration and go back to it: %+v", name, pf)
		}
		if strings.Contains(pf.saveCmd, l110File) || strings.Contains(pf.rollbackCmd, l110File) {
			t.Errorf("%s: the kept configuration shares a file with the restore's", name)
		}
	}
}

func TestServerStateIsReadFromTheConfiguration(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  string
		want bool
	}{
		"eos":                   {"hostname a\ntacacs-server host 172.100.100.1 key 7 x\n", true},
		"iosxe":                 {"tacacs server port49-host\n address ipv4 172.100.100.1\n key 7 x\n", true},
		"junos":                 {"system {\n    tacplus-server {\n        172.100.100.1 {\n", true},
		"none":                  {"hostname a\ninterface Management1\n ip address 172.100.100.5/24\n", false},
		"addr without a server": {"ntp server 172.100.100.1\n", false},
	} {
		if got := l110HasServer(tc.cfg); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestJunosHashIsTheQuotedHashNotAWordOfAComment(t *testing.T) {
	hash := randomHash()
	cfg := "system {\n    login {\n        user breakglass {\n            authentication {\n" +
		"                /* The plain form is not converted\n                   encrypted-password at commit; on that image it does not, and\n                   so on. */\n" +
		"                encrypted-password \"" + hash + "\";\n            }\n        }\n    }\n}\n"
	if got := junosHashOf(cfg, "breakglass"); got != hash {
		t.Errorf("got an entry of %d characters, want the hash of %d", len(got), len(hash))
	}
	if got := junosHashOf("system {\n login {\n  user breakglass {\n   authentication {\n    encrypted-password at commit; no hash here\n   }\n  }\n }\n}\n", "breakglass"); got != "" {
		t.Errorf("a line of prose is taken for a hash: %d characters", len(got))
	}
}

func TestOddSecretsAreNamedByPositionAndLengthOnly(t *testing.T) {
	good := []string{fixtureSecret(t), randomHash()}
	if odd := l110OddSecrets(good); len(odd) != 0 {
		t.Errorf("good values called odd: %v", odd)
	}
	word := "encrypted-password at commit; no"
	odd := l110OddSecrets(append(append([]string{}, good...), word, "ab"))
	if len(odd) != 2 || !strings.Contains(odd[0], "entry 3 of 4 has 32 characters") || !strings.Contains(odd[1], "entry 4 of 4 has 2 characters") {
		t.Errorf("odd entries: %v", odd)
	}
	for _, o := range odd {
		if strings.Contains(o, "commit") {
			t.Errorf("a value is in the message: %q", o)
		}
	}
}

func TestEditsAreRunAsTheyArePrinted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	text := "! Cisco IOS XE\n! Image: x\n\n!\nversion 17.13\nhostname a\n!\nend\nend\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l110RunEdit(l110Edits[0].Cmd, path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "version 17.13\nhostname a\n!\nend\nend\n" {
		t.Errorf("after the first edit:\n%s", b)
	}
	if err := l110RunEdit(l110Edits[1].Cmd, path); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if string(b) != "version 17.13\nhostname a\n!\nend\n" {
		t.Errorf("after the second edit (one end, last):\n%s", b)
	}
	if !strings.Contains(l110EditedCommand(1), l110Edits[0].Cmd) || !strings.Contains(l110EditedCommand(1), " && ") {
		t.Errorf("the command to type does not hold both edits: %s", l110EditedCommand(1))
	}
	if strings.Contains(l110EditedCommand(0), l110Edits[1].Cmd) {
		t.Error("the first edit's command holds the second")
	}
	// a file with no end at all gets one
	_ = os.WriteFile(path, []byte("version 1\nhostname a\n"), 0o600)
	_ = l110RunEdit(l110Edits[1].Cmd, path)
	if b, _ = os.ReadFile(path); string(b) != "version 1\nhostname a\nend\n" {
		t.Errorf("no end: %q", b)
	}
	// FILE with a space in its path
	spaced := filepath.Join(dir, "a b")
	_ = os.WriteFile(spaced, []byte("x\nversion 1\n"), 0o600)
	if err := l110RunEdit(l110Edits[0].Cmd, spaced); err != nil {
		t.Fatal(err)
	}
	if b, _ = os.ReadFile(spaced); string(b) != "version 1\n" {
		t.Errorf("a path with a space: %q", b)
	}
}

func TestShapeNamesNoValue(t *testing.T) {
	v := fixtureSecret(t)
	got := l110Shape("! a " + v + "\n!\nversion 17\nhostname " + v + "\n!\nend\n")
	if strings.Contains(got, v) || !strings.Contains(got, "2 lines above `version`") || !strings.Contains(got, "last three lines: !, end") && !strings.Contains(got, "other, !, end") {
		t.Errorf("shape: %s", got)
	}
	if g := l110Shape("version 1\r\nend"); !strings.Contains(g, "1 carriage returns") || !strings.Contains(g, "ends in a newline: no") {
		t.Errorf("shape: %s", g)
	}
}

func TestJunosRefusalsAreErrorsNotTheWordNoErrors(t *testing.T) {
	reply := "load override /var/tmp/l110.restore\r\nload complete\r\nno errors from openconfig-system.slax\r\nno errors from openconfig-aaa.slax\r\n" +
		"warning: statement not found\r\nerror: configuration check-out failed\r\n[edit system] syntax error\r\n"
	n, shown := l110JunosRefused(reply, nil, 10)
	if n != 2 || len(shown) != 2 {
		t.Errorf("%d refusals %v, want the two lines of error and syntax error", n, shown)
	}
	if n, _ := l110JunosRefused("load complete\r\nconfiguration check succeeds\r\ncommit complete\r\n", nil, 5); n != 0 {
		t.Errorf("a clean reply has %d refusals", n)
	}
}

// Comment lines of a backup (Oxidized's block above the configuration, and `!` lines inside it) hold words that look like secrets;
// none of them may get a value, and no value may come from one.
func TestCommentLinesOfABackupGetNoValue(t *testing.T) {
	r := testRestorer(t)
	for name, c := range map[string]struct{ backup string }{
		"ios":  {"! Cisco IOS XE\n! username x secret 9 <secret hidden>\n! key 7 <secret hidden>\nversion 17\nusername breakglass privilege 15 secret 9 <secret hidden>\nend\n"},
		"eos":  {"! Arista\n! enable secret sha512 <secret hidden>\nusername breakglass role network-admin secret sha512 <secret hidden>\n"},
		"nxos": {"!Command: show running-config\n! password 5 <secret hidden>\nusername breakglass password 5 <secret hidden> role network-admin\n"},
	} {
		restored, rep := restoreFromBackup(c.backup, r)
		for i, ln := range strings.Split(c.backup, "\n") {
			if strings.HasPrefix(ln, "!") && strings.Split(restored, "\n")[i] != ln {
				t.Errorf("%s: comment line %d was changed", name, i+1)
			}
		}
		if len(rep.Values) != 1 {
			t.Errorf("%s: %d values made, want one (the break-glass account's)", name, len(rep.Values))
		}
		if odd := l110OddSecrets(rep.Values); len(odd) != 0 {
			t.Errorf("%s: %v", name, odd)
		}
	}
}

func TestRollbackAbortIsJudgedByTheConfigurationNotTheMessage(t *testing.T) {
	secret := fixtureSecret(t)
	own7 := "0" + strings.ToUpper(fixtureSecret(t)) // a device's own type 7 form: no value this run made
	out := "configure replace flash:l110.restore force\r\nThis may take a few minutes...\r\nThe rollback configlet from the last pass is listed below:\r\n********\r\n!List of Rollback Commands:\r\n" +
		"enable secret 0 " + secret + "\r\nusername breakglass privilege 15 secret 0 " + secret + "\r\n" +
		"no enable secret 9 " + own7 + "\r\nno username breakglass privilege 15 secret 9 " + own7 + "\r\n" +
		"tacacs server port49-host\r\n no key 7 " + own7 + "\r\ntacacs server port49-host\r\n key 0 " + secret + "\r\n" +
		"interface GigabitEthernet1\r\n ip nat outside\r\nend\r\n********\r\nRollback aborted after 5 passes\r\nxe1#"
	if l110AbortPasses(out) != 5 || l110AbortPasses("Rollback Done") != 0 {
		t.Errorf("passes %d", l110AbortPasses(out))
	}
	if n, _ := l110Refused(out, []string{secret}, 5); n != 0 {
		t.Errorf("the abort message is counted as %d refusals", n)
	}
	if n, _ := l110Refused(out+"\r\n%The input file is not a valid config file.", nil, 5); n != 1 {
		t.Errorf("a real refusal next to it is counted as %d", n)
	}
	kinds, blocks, other := l110ConfigletSummary(l110Configlet(out), []string{secret})
	if kinds["local_password"] != 2 || kinds["enable_or_root_password"] != 2 || kinds["tacacs_radius_key"] != 2 {
		t.Errorf("kinds %v", kinds)
	}
	if blocks != 2 {
		t.Errorf("%d block headers, want the two tacacs server headers", blocks)
	}
	sort.Strings(other)
	if strings.Join(other, "|") != "interface GigabitEthernet1|ip nat outside" {
		t.Errorf("other commands %q", other)
	}
	for _, o := range other {
		if strings.Contains(o, secret) || strings.Contains(o, own7) {
			t.Error("a value in the listing")
		}
	}
}

// Whatever a line of the listing is, a value after a word of a secret is not printed, also one this run never made.
func TestAListedLineHidesTheValueAfterAWordOfASecretByForm(t *testing.T) {
	own7 := "0" + strings.ToUpper(fixtureSecret(t))
	for _, line := range []string{"key 7 " + own7, "no key 7 " + own7, "key-string 7 " + own7, "pre-shared-key address 1.1.1.1 key 6 " + own7,
		"ip ospf message-digest-key 1 md5 7 " + own7, "snmp-server community " + own7 + " RO"} {
		if got := l110MaskForm(line, nil); strings.Contains(got, own7) || strings.Contains(got, own7[:10]) {
			t.Errorf("%q shows a value", strings.SplitN(line, " ", 2)[0])
		}
	}
	// and an ordinary word is not touched
	if got := l110MaskForm("interface GigabitEthernet1", nil); got != "interface GigabitEthernet1" {
		t.Errorf("%q", got)
	}
}
