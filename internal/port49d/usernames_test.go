package port49d

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/tacacs/wire"
)

// typedPassword is a password as a person would choose one, new in each run.
func typedPassword() string { return "Sommer-" + strings.ToLower(rand.Text()[:10]) }

// A running port49d, with a policy and without: what it knows at start, a
// password typed as the username, and the switch turned on and off by SIGHUP.
func TestRunLeavesOutAUsernameItDoesNotKnow(t *testing.T) {
	for _, withPolicy := range []bool{true, false} {
		t.Run(map[bool]string{true: "policy", false: "no policy"}[withPolicy], func(t *testing.T) {
			var out, log syncBuffer
			e, o := stderr, stdout
			t.Cleanup(func() { stderr, stdout = e, o })
			stderr, stdout = &out, &log
			cfgPath := writeRunConfig(t, brokerConfig(t, minimalPolicy).Broker)
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !withPolicy {
				raw = append(raw[:bytes.Index(raw, []byte("\nbroker:"))+1], runDaemonKeys...)
			}
			configure := func(block string) {
				t.Helper()
				if err := os.WriteFile(cfgPath, []byte(string(raw)+"\n"+block), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			configure("decision_log: {local_usernames: [breakglass]}\n")
			dev := tacacsClient{t, startSplitDaemon(t, cfgPath, &out, 1), []byte("run-test-secret")}
			last := func(event string, n int) map[string]any {
				t.Helper()
				waitForCount(t, &log, `"event":"`+event+`"`, n)
				recs := records(t, &log, event)
				return recs[n-1]["session"].(map[string]any)
			}
			hidden := func(s map[string]any) bool {
				return s["username"] == nil && s["username_redacted"] == true && s["username_unknown"] == true
			}

			dev.login("Breakglass", "x")
			if s := last("redeem", 1); s["username"] != "breakglass" || s["username_unknown"] != nil {
				t.Errorf("a listed account: %v", s)
			}
			dev.login("alice", "x")
			if s := last("redeem", 2); withPolicy != (s["username"] == "alice") || withPolicy == hidden(s) {
				t.Errorf("a name of the policy (%v): %v", withPolicy, s)
			}
			secret := typedPassword()
			dev.login(secret, "x")
			if s := last("redeem", 3); !hidden(s) {
				t.Errorf("a password as the username: %v", s)
			}
			dev.authorize(secret)
			if s := last("authorize_session", 1); !hidden(s) {
				t.Errorf("in a session authorization: %v", s)
			}
			dev.exchange(wire.TypeAcct, wire.AcctRequest{Flags: wire.AcctFlagStop, AuthenMethod: wire.AuthenMethodLocal,
				AuthenType: wire.AuthenTypeASCII, Service: wire.AuthenServiceLogin, User: []byte(secret),
				Args: [][]byte{[]byte("service=shell")}}.Encode())
			if s := last("account", 1); !hidden(s) {
				t.Errorf("in a session stop: %v", s)
			}

			until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			configure(`decision_log: {show_unknown_usernames_until: "` + until + `"}` + "\n")
			if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			waitFor(t, &out, "port49d: until "+until+" a password that somebody types as their username is readable")
			waitFor(t, &out, "decision_log.local_usernames now has 0 name(s), 1 before")
			if got := unknownShown(t, &out); got != "1" {
				t.Errorf("the metric is %s while the switch is on", got)
			}
			other := typedPassword()
			dev.login(other, "x")
			if s := last("redeem", 4); s["username"] != strings.ToLower(other) || s["username_unknown"] != true || s["username_redacted"] != nil {
				t.Errorf("with the switch on: %v", s)
			}

			configure("")
			if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			waitFor(t, &out, "SIGHUP: usernames port49d does not know are left out of the decision log again")
			if got := unknownShown(t, &out); got != "0" {
				t.Errorf("the metric is %s after the switch", got)
			}
			dev.login(secret, "x")
			if s := last("redeem", 5); !hidden(s) {
				t.Errorf("after the switch: %v", s)
			}
			if strings.Contains(strings.ToLower(out.String()+log.String()), strings.ToLower(secret)) {
				t.Error("the password is in port49d's output")
			}
			if strings.Contains(strings.ToLower(out.String()), strings.ToLower(other)) {
				t.Error("the second password is on stderr")
			}
		})
	}
}

func unknownShown(t *testing.T, out *syncBuffer) string {
	t.Helper()
	addr := regexp.MustCompile(`metrics on (127\.0\.0\.1:\d+)`).FindStringSubmatch(out.String())
	if addr == nil {
		t.Fatal("no metrics address said")
	}
	resp, err := http.Get("http://" + addr[1] + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^port49_decision_log_unknown_usernames_shown (\d)$`).FindSubmatch(body)
	if m == nil {
		t.Fatal("no port49_decision_log_unknown_usernames_shown")
	}
	return string(m[1])
}

// A file that does not read keeps what is in force, says so, and does not
// prolong the switch.
func TestADecisionLogBlockThatDoesNotReadKeepsTheOldOne(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "port49d.yaml")
	var out bytes.Buffer
	cfg := config.Config{DecisionLog: config.DecisionLog{LocalUsernames: []string{"breakglass"}, ShowUnknownUntil: now.Add(time.Hour)}}
	k := newKnownNames(cfg, path, nil, func() time.Time { return now })
	k.out = &out
	for _, body := range []string{"decision_log: {show_unknown_usernames_until: \"2026-12-22T12:00:00Z\"}", "decision_log: [", "decision_log: {x: 1}"} {
		out.Reset()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		k.reread()
		if s := out.String(); !strings.Contains(s, "port49d: SIGHUP: decision_log is not re-read, so its earlier settings still apply. Correct "+path) ||
			!strings.Contains(s, "port49d: until 2026-12-20T13:00:00Z a password") || !k.Shown() {
			t.Errorf("%s: %q", body, s)
		}
	}
	now = now.Add(time.Hour)
	if k.Shown() || len(showsUnknownNames(k.cur, now)) != 0 {
		t.Error("the switch outlived its end")
	}
	// Nothing changed: nothing is said.
	out.Reset()
	if err := os.WriteFile(path, []byte("decision_log: {local_usernames: [breakglass]}"), 0o600); err != nil {
		t.Fatal(err)
	}
	k.reread()
	if out.Len() != 0 {
		t.Errorf("a re-read that changes nothing says %q", out.String())
	}
}

// A new policy's names count from its first record on, and an old one's stop.
func TestTheNamesOfThePolicyInForce(t *testing.T) {
	cfg := brokerConfig(t, minimalPolicy)
	live := policy.NewLive(buildPolicy(t, cfg, minimalPolicy))
	declared := declaredIn(live)
	if !declared("alice") || declared("bob") {
		t.Fatal("want alice alone")
	}
	live.Swap(buildPolicy(t, cfg, strings.Replace(minimalPolicy, "username: alice", "username: bob", 1)))
	if declared("alice") || !declared("bob") {
		t.Fatal("want bob alone after the reload")
	}
}

func TestCheckConfigWarnsThatUnknownUsernamesAreShown(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		until time.Time
		want  bool
	}{{now.Add(time.Hour), true}, {now.Add(-time.Hour), false}, {time.Time{}, false}} {
		cfg := config.Config{DecisionLog: config.DecisionLog{ShowUnknownUntil: c.until}}
		if got := strings.Contains(strings.Join(configWarnings(cfg, nil, "", now), "\n"), "decision_log.show_unknown_usernames_until is set"); got != c.want {
			t.Errorf("until %v: warned %v", c.until, got)
		}
	}
}
