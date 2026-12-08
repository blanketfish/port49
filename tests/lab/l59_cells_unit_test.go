//go:build lab

package lab

import (
	"slices"
	"testing"

	"github.com/blanketfish/port49/tests/lab/labcreds"
)

const l59ConnectionsOut = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.3000                 *.*                    LISTEN
tcp4       0      0  10.0.0.15.3221         *.*                    LISTEN
tcp4       0      0  10.0.0.15.22           10.0.0.1.51234         ESTABLISHED
tcp4       0      0  127.0.0.1.3000         *.*                    LISTEN
tcp6       0      0  *.22                   *.*                    LISTEN
`

func TestL59ParseListeners(t *testing.T) {
	want := []l59Listener{{"*", 3000}, {"10.0.0.15", 3221}, {"127.0.0.1", 3000}, {"*", 22}}
	got := l59ParseListeners(l59ConnectionsOut)
	if !slices.Equal(got, want) {
		t.Fatalf("listeners = %v, want %v", got, want)
	}
}

func TestL59ParseFxp0(t *testing.T) {
	out := "Interface               Admin Link Proto    Local                 Remote\n" +
		"fxp0.0                  up    up   inet     10.0.0.15/24\n"
	got, err := l59ParseFxp0(out)
	if err != nil || got != "10.0.0.15" {
		t.Fatalf("fxp0 = %q, %v; want 10.0.0.15", got, err)
	}
	if _, err := l59ParseFxp0("Interface Admin Link Proto Local Remote\nfxp0.0 up up\n"); err == nil {
		t.Fatal("output with no inet address must error")
	}
}

func TestL59TunnelTargets(t *testing.T) {
	cases := []struct {
		name string
		ls   []l59Listener
		want []string
	}{
		{"wildcard", []l59Listener{{"*", 3000}}, []string{"10.0.0.15:3000", "127.0.0.1:3000"}},
		{"specific then wildcard", []l59Listener{{"10.0.0.15", 3000}, {"*", 3000}}, []string{"10.0.0.15:3000", "127.0.0.1:3000"}},
		{"nothing on the port", []l59Listener{{"*", 22}, {"127.0.0.1", 3221}}, nil},
	}
	for _, c := range cases {
		if got := l59TunnelTargets(c.ls, 3000, "10.0.0.15"); !slices.Equal(got, c.want) {
			t.Errorf("%s: targets = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestL59RestVariants(t *testing.T) {
	v := l59RestVariants("10.0.0.15")
	if len(v) != 2 {
		t.Fatalf("variants = %v, want 2", v)
	}
	if !slices.Equal(v[0], []string{"set system services rest http port 3000"}) {
		t.Errorf("first variant = %v", v[0])
	}
	if len(v[1]) != 2 || v[1][1] != "set system services rest http addresses 10.0.0.15" {
		t.Errorf("second variant = %v", v[1])
	}
}

func TestL59MatchWord(t *testing.T) {
	for _, bad := range []string{"x\rrequest system reboot", "a?", "a\tb", "\x15", `a"b`, "", "a b", "a|b", `a\b`, "a\nb"} {
		if l59MatchWord(bad) {
			t.Errorf("%q must be refused", bad)
		}
	}
	for _, ok := range []string{"p49-l59", "sshd", "10.0.0.1:830"} {
		if !l59MatchWord(ok) {
			t.Errorf("%q must pass", ok)
		}
	}
}

// The lab TACACS+ key is always in the secret list, whatever the pool holds.
func TestL59SecretsHoldTheLabKey(t *testing.T) {
	found := false
	for _, s := range l59Secrets(nil)() {
		if s == labcreds.Key {
			found = true
		}
	}
	if !found {
		t.Fatal("the lab TACACS+ key is missing from l59Secrets")
	}
}
