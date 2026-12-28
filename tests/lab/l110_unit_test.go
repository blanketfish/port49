//go:build lab

package lab

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
