package policy

// What Within calls no wider never permits a
// command today's answer refuses.

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/engine"
)

func TestWhatWithinCallsNoWiderNeverPermitsWhatTodayRefuses(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	words := []string{"show", "configure", "reload", "clear"}
	second := []string{"version", "tech", "bgp", "now"}
	rule := func() string {
		a := append([]string{"*"}, words...)
		b := append([]string{"*", "**", ""}, second...)
		return strings.TrimSpace(a[r.Intn(len(a))] + " " + b[r.Intn(len(b))])
	}
	list := func(n int) string {
		var out []string
		for range n {
			out = append(out, `"`+rule()+`"`)
		}
		return strings.Join(out, ", ")
	}
	levels := []string{"readonly", "operator", "admin"}
	n, within, strict, asked, permitted := 0, 0, 0, 0, 0
	for i := range 3000 {
		plat := []string{"arista_eos", "cisco_nxos", "cisco_iosxe", "nokia_srlinux", "juniper_junos"}[i%5]
		dev := admission.Device{Name: "d1", Platform: plat, Attributes: map[string]string{}}
		role := func(name, extra string) string {
			return fmt.Sprintf("  - {name: %s%s, permit: [%s], deny: [%s]}\n", name, extra, list(1+r.Intn(3)), list(r.Intn(2)))
		}
		body := "\nplatform_set: 1.4.0\nscopes:\n  - {name: all_devices, match: {}}\nroles:\n" +
			role("a", ", privilege: "+levels[r.Intn(3)]) + role("b", ", privilege: "+levels[r.Intn(3)]) + role("c", "") +
			"subjects:\n"
		grants := "grants:\n"
		for _, s := range []string{"a", "b", "c"} {
			body += "  - {name: s" + s + ", group: g" + s + ", token_ttl: 60s}\n"
			grants += "  - {subject: s" + s + ", scope: all_devices, roles: [" + s + "]}\n"
		}
		p, err := Parse([]byte(body+grants), Env{Devices: []admission.Device{dev}, Directory: DirectoryOn, Now: time.Now()})
		if err != nil {
			continue
		}
		pick := func() (Resolution, error) {
			m := Member{Principal: "user:a@example.com", Directory: true, Username: "a"}
			for _, g := range []string{"ga", "gb", "gc"} {
				if r.Intn(2) == 0 {
					m.GroupNames = append(m.GroupNames, g)
				}
			}
			return p.ResolveMember(m, dev, time.Now())
		}
		old, err1 := pick()
		now, err2 := pick()
		if err1 != nil || err2 != nil {
			continue
		}
		n++
		if !p.Within(old.Blob, old.MaxPrivilege, old.Enable, now, dev) {
			continue
		}
		within++
		if fmt.Sprint(old.Blob) != fmt.Sprint(now.Blob) {
			strict++
		}
		if p.levelIndex(old.Level) > p.levelIndex(now.Level) {
			t.Fatalf("%s: level %s is within %s", plat, old.Level, now.Level)
		}
		was, err1 := engine.Compile(old.Blob)
		is, err2 := engine.Compile(now.Blob)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		for _, a := range append(words, "sh", "rel") {
			for _, b := range append(second, "", "ver", "x y") {
				v := strings.Fields(a + " " + b)
				for i := range v {
					if i == 0 {
						v[i] = "cmd=" + v[i]
					} else {
						v[i] = "cmd-arg=" + v[i]
					}
				}
				asked++
				if was.Command(v).Permit {
					permitted++
				}
				if was.Command(v).Permit && !is.Command(v).Permit {
					t.Fatalf("%s: %v is permitted by the token and refused today\n%s", plat, v, body)
				}
			}
		}
	}
	t.Logf("%d pairs, %d within, %d of them not the same answer; %d commands asked, %d permitted by the token", n, within, strict, asked, permitted)
}
