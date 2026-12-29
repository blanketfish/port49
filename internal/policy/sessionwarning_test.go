package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/platform/platformtest"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// The size of a login reply counts the session warning where port49d.yaml sends it, and the larger size is judged. Each
// size is the length of what the encoder makes.
func TestTheReplySizeCountsTheSessionWarning(t *testing.T) {
	on := func(within time.Duration, platforms ...string) *SessionWarning {
		return &SessionWarning{within, platforms}
	}
	junos := "juniper_junos"
	for _, c := range []struct {
		name  string
		bytes int // of the reply without the warning
		w     *SessionWarning
		age   SessionAge
		left  time.Duration // when the longest warning is sent; 0 for none
		over  bool
	}{
		{"30 minutes, 255 bytes", 205, on(30*time.Minute, junos), SessionAge{}, 30 * time.Minute, false},
		{"30 minutes, 256 bytes", 206, on(30*time.Minute, junos), SessionAge{}, 30 * time.Minute, true},
		{"100 minutes, 256 bytes", 205, on(100*time.Minute, junos), SessionAge{}, 100 * time.Minute, true},
		{"1000 minutes, 256 bytes", 204, on(1000*time.Minute, junos), SessionAge{}, 1000 * time.Minute, true},
		{"a session shorter than the setting", 205, on(24*time.Hour, junos), SessionAge{Least: time.Hour}, time.Hour, false},
		{"a session with no end", 250, on(30*time.Minute, junos), SessionAge{Never: true}, 0, false},
		{"turned off", 250, on(0, junos), SessionAge{}, 0, false},
		{"Junos not listed", 250, on(30*time.Minute, "arista_eos"), SessionAge{}, 0, false},
		{"over without it, and not listed", 256, on(30 * time.Minute), SessionAge{}, 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := env()
			e.SessionWarning = c.w
			p, err := parseSet([]byte("platform_set: "+platform.DefaultSet+"\n"+scopeOK+roleOK+subjOK+grantOK), e)
			if err != nil {
				t.Fatal(err)
			}
			attr := strings.Repeat("x", c.bytes-7)
			res := Resolution{Blob: engine.Blob{Attributes: []string{attr}}, SessionAge: c.age}
			sent := wire.AuthorResponse{Status: wire.AuthorStatusPassAdd, Args: [][]byte{[]byte(attr)}}
			want := fmt.Sprintf("; the reply is %d bytes", len(sent.Encode()))
			if c.left > 0 {
				sent.ServerMsg = []byte(platform.SessionWarning(c.left))
				want += fmt.Sprintf(", and up to %d with the session warning", len(sent.Encode()))
			}
			if c.over {
				want += ReplySizeWarning
			}
			if got := p.replySize(p.subs["s"], p.env.Devices[4], res, noon); got != want {
				t.Errorf("says\n%s\nnot\n%s", got, want)
			}
		})
	}
}

// Where port49d.yaml was not read, only a reply that the warning alone could take over 255 bytes says so, and it isn't
// judged as one that is too long.
func TestTheReplySizeSaysWhereTheSessionWarningIsNotKnown(t *testing.T) {
	p := mustParse(t, "platform_set: "+platform.DefaultSet+"\n"+scopeOK+roleOK+subjOK+grantOK)
	const hint = " with the session warning, if your port49d.yaml sends it to this platform: pass --port49d-config to check"
	for bytes, want := range map[int]string{203: "; the reply is 203 bytes", 204: "; the reply is 204 bytes, and up to 256" + hint,
		255: "; the reply is 255 bytes, and up to 307" + hint, 256: "; the reply is 256 bytes" + ReplySizeWarning} {
		res := Resolution{Blob: engine.Blob{Attributes: []string{strings.Repeat("x", bytes-7)}}}
		if got := p.replySize(p.subs["s"], p.env.Devices[4], res, noon); got != want {
			t.Errorf("says\n%s\nnot\n%s", got, want)
		}
	}
}

// A name that isn't known here comes on top of both sizes, so neither is the most.
func TestTheReplySizeWithTheSessionWarningAndAnUnknownName(t *testing.T) {
	const start = "; the reply is at least 213 bytes, plus the {username} port49d fills in at login, and at least "
	for name, c := range map[string]struct {
		w    *SessionWarning
		want string
	}{
		"listed": {&SessionWarning{30 * time.Minute, []string{"juniper_junos"}}, start + "263 with the session warning"},
		"port49d.yaml not read": {nil, start + "265 with the session warning, if your port49d.yaml sends it to this platform: " +
			"pass --port49d-config to check"},
	} {
		t.Run(name, func(t *testing.T) {
			e := env()
			e.SessionWarning = c.w
			p, err := parseSet([]byte("platform_set: "+platform.DefaultSet+"\n"+scopeOK+roleOK+
				"subjects:\n  - {name: s, group: netops, token_ttl: 60s}\n"+grantOK), e)
			if err != nil {
				t.Fatal(err)
			}
			res := Resolution{Blob: engine.Blob{Attributes: []string{strings.Repeat("x", 206) + "{username}"}}}
			if got := p.replySize(p.subs["s"], p.env.Devices[4], res, noon); got != c.want+ReplySizeWarning {
				t.Errorf("says\n%s\nnot\n%s", got, c.want+ReplySizeWarning)
			}
		})
	}
}

// The notice is said once, for the Junos platforms that port49d.yaml lists and the inventory has.
func TestTheSessionWarningNotice(t *testing.T) {
	const pinned = "platform_set: " + platform.DefaultSet + "\n"
	variant := env()
	variant.Devices[4].Platform = "srx_variant"
	for _, c := range []struct {
		name, head string
		env        Env
		w          *SessionWarning
		want       string // the platforms it names
	}{
		{"not read", pinned, env(), nil, ""},
		{"listed", pinned, env(), &SessionWarning{30 * time.Minute, []string{"juniper_junos"}}, "juniper_junos"},
		{"two platforms", pinned + "platforms:\n  srx_variant: {based_on: juniper_junos}\n", variant,
			&SessionWarning{30 * time.Minute, []string{"srx_variant", "juniper_junos"}}, "juniper_junos and srx_variant"},
		{"turned off", pinned, env(), &SessionWarning{0, []string{"juniper_junos"}}, ""},
		{"another platform listed", pinned, env(), &SessionWarning{30 * time.Minute, []string{"arista_eos"}}, ""},
		// A set that sends Junos no rules has short replies.
		{"a set that sends no rules", "platform_set: " + platformtest.Version + "\n", env(), &SessionWarning{30 * time.Minute, []string{"juniper_junos"}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.env.SessionWarning = c.w
			p, err := parseSet([]byte(c.head+scopeOK+roleOK+subjOK+grantOK), c.env)
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if c.want != "" {
				want = "session.end_warning_platforms in your port49d.yaml lists " + c.want + ". In a login shortly before " +
					"the session ends, that makes the reply up to 50 bytes longer. Junos did not show this warning in our tests, " +
					"so you lose nothing if you take " + c.want + " off the list"
			}
			if got := p.SessionWarningNotice(); got != want {
				t.Errorf("says\n%s\nnot\n%s", got, want)
			}
		})
	}
}
