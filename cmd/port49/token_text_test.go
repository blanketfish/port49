//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
)

const goodToken = "abcdefghijklmnopqrstuvwxyz0123456789"

// notText are tokens a person could not type: one with a byte outside 0x21 to 0x7E.
var notText = []string{goodToken[:10] + " " + goodToken[10:], " " + goodToken, goodToken + "\n", goodToken + "\tx",
	goodToken + "\x1b[2J", goodToken + "\x00", goodToken + "\x7f", goodToken + "\u009b2J", goodToken + "\u00e9",
	goodToken + "\u202e", goodToken + "\u2028x", goodToken + "\u00a0x", goodToken + "\uff11"}

// `port49 workload token` checks a login and an enable token as the other
// commands do: a device whose token is not text is left out of every format
// and named under refused, and the others are written.
func TestWorkloadTokenLeavesOutATokenThatIsNotText(t *testing.T) {
	for _, field := range []string{"login", "enable"} {
		for _, bad := range notText {
			answer := func(w http.ResponseWriter, req api.MintRequest) {
				resp := api.MintResponse{Principal: "spiffe://corp.example.com/host/job-01", Subject: "svc_job"}
				for _, d := range req.Devices {
					it := api.MintItem{Device: d, Verdict: "permit", Address: "10.0.0.1", Platform: "arista_eos", Username: "alice",
						Login: goodToken, Enable: goodToken, ExpiresAt: "2099-01-01T00:00:00Z"}
					if d == "leaf1" && field == "login" {
						it.Login = bad
					} else if d == "leaf1" {
						it.Enable = bad
					}
					resp.Results = append(resp.Results, it)
				}
				_ = json.NewEncoder(w).Encode(resp)
			}
			for _, form := range []string{"lines", "--out", "--json"} {
				args := append([]string{"workload", "token"}, workloadBroker(t, answer)...)
				args = append(args, "--enable")
				file := filepath.Join(t.TempDir(), "tokens.tsv")
				switch form {
				case "--json":
					args = append(args, "--json")
				case "--out":
					args = append(args, "--out", file)
				}
				var o, e bytes.Buffer
				code := run(append(args, "--", "leaf1", "leaf2"), &o, &e)
				text := o.String()
				if form == "--out" {
					b, _ := os.ReadFile(file)
					text = string(b)
				}
				all := text + e.String()
				if code != 1 || !strings.Contains(text, "leaf2") || strings.Contains(text, "leaf1") && form != "--json" ||
					strings.ContainsAny(all, "\x1b\x00\x7f\u009b\u202e\u2028\u00a0\uff11\u00e9") || strings.Contains(all, " "+goodToken[10:]) {
					t.Errorf("%s %q, %s: exit %d\nstdout %q\nstderr %q", field, bad, form, code, text, e.String())
					continue
				}
				if form == "--json" {
					var a struct {
						Results []api.MintItem `json:"results"`
						Refused []struct{ Device, Error, Detail string }
					}
					if err := json.Unmarshal([]byte(text), &a); err != nil || len(a.Results) != 1 || a.Results[0].Device != "leaf2" ||
						len(a.Refused) != 1 || a.Refused[0].Device != "leaf1" || a.Refused[0].Error != "no_token" ||
						!strings.Contains(a.Refused[0].Detail, "not text") {
						t.Errorf("%s %q: %v %+v", field, bad, err, a)
					}
				}
			}
		}
	}
}

// A script that asks for one device with --json gets the reason on stdout too.
func TestTokenJSONSaysWhyThereIsNoToken(t *testing.T) {
	for _, bad := range []string{goodToken + "\nshow run", ""} {
		item := api.MintItem{Device: "leaf1", Verdict: "permit", Address: "10.0.0.1", Platform: "arista_eos", Username: "alice",
			Login: goodToken, Enable: bad, ExpiresAt: "2099-01-01T00:00:00Z"}
		if bad == "" {
			item.Login = ""
		}
		code, out, _ := runStub(t, stubCase{"", []string{"token", "--enable", "--json", "leaf1"}, "/token", 200, item})
		var f struct{ Error, Detail string }
		if err := json.Unmarshal([]byte(out), &f); err != nil || code != 1 || f.Error != "no_token" || f.Detail == "" ||
			strings.Contains(out, "show run") {
			t.Errorf("%q: exit %d, %v, %+v", bad, code, err, f)
		}
	}
}

// rawForATerminal is whether s holds a character a terminal acts on or that
// reorders what it shows: a control but the newline, a format character, a
// line or paragraph separator.
func rawForATerminal(s string) bool {
	for _, r := range s {
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			return true
		}
	}
	return false
}

// `identity --json` and the second-factor answer of `token --json` write a
// control or direction character as a \u escape, and a script decodes the
// value unchanged.
func TestJSONAnswersEscapeWhatATerminalActsOn(t *testing.T) {
	text := "x\x1b]0;t\x07\x1b[2J\u009b\u202e\u200c\u2028y"
	var id api.Identity
	fillStrings(reflect.ValueOf(&id).Elem(), text)
	code, out, _ := runStub(t, stubCase{"", []string{"identity", "--json"}, "/identity", 200, id})
	var got api.Identity
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || rawForATerminal(out) || got.Principal != text || got.Groups[0] != text {
		t.Errorf("identity --json: exit %d, %v, raw %v", code, err, rawForATerminal(out))
	}

	req := api.PerLoginMFA{Challenge: "c", Accept: []string{text}, ReuseFrom: text, Levels: []api.MFALevel{{}}}
	sock := statusStub(t, agent.Status{}, req)
	withTerminal(t, false)
	var o, e bytes.Buffer
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	code = run([]string{"token", "--json", "core-sw01"}, &o, &e)
	var f struct {
		PerLoginMFA struct {
			Accept    []string `json:"accept"`
			ReuseFrom string   `json:"reuse_from"`
		} `json:"per_login_mfa"`
	}
	if err := json.Unmarshal(o.Bytes(), &f); err != nil || code != 1 || rawForATerminal(o.String()) ||
		f.PerLoginMFA.ReuseFrom != text || len(f.PerLoginMFA.Accept) != 1 || f.PerLoginMFA.Accept[0] != text {
		t.Errorf("token --json: exit %d, %v, raw %v, %q", code, err, rawForATerminal(o.String()), o.String())
	}
}

// fillStrings sets every string v holds to text and gives every empty slice one element.
func fillStrings(v reflect.Value, text string) {
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				fillStrings(f, text)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() != reflect.Uint8 {
			s := reflect.MakeSlice(v.Type(), 1, 1)
			fillStrings(s.Index(0), text)
			v.Set(s)
		}
	case reflect.String:
		v.SetString(text)
	}
}

// A login whose touch the agent refuses says so, and says not to touch the key, right after
// "touch your key now", which was printed before the agent was asked.
func TestARefusedLoginsTouchSaysNotToTouch(t *testing.T) {
	sock := agentStub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/status":
			_ = json.NewEncoder(w).Encode(agent.Status{TouchKey: true, TouchKeyState: "present"})
		case "/mfa/touch":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(api.Error{Error: "touch_busy", Detail: "waiting"})
		default:
			w.WriteHeader(http.StatusPreconditionRequired)
			_ = json.NewEncoder(w).Encode(api.PerLoginMFA{Challenge: "c", Accept: []string{"hardware_key_touch"}, Methods: []string{"hardware_key_touch"}})
		}
	}))
	withTerminal(t, false)
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	var o, e bytes.Buffer
	code := run([]string{"token", "core-sw01"}, &o, &e)
	s := e.String()
	i, j := strings.Index(s, "touch your key now"), strings.Index(s, "don't touch your key")
	if code != 1 || i < 0 || j < i || !strings.Contains(s, "waiting for a touch for another request") {
		t.Errorf("exit %d, stderr %q", code, s)
	}
}

// The workload commands' JSON writes control and direction characters of the
// principal and subject as \u escapes too.
func TestWorkloadJSONEscapesWhatATerminalActsOn(t *testing.T) {
	text := "x\x1b[2J\u009b\u202e\u2028y"
	answer := func(w http.ResponseWriter, req api.MintRequest) {
		resp := api.MintResponse{Principal: text, Subject: text}
		for _, d := range req.Devices {
			resp.Results = append(resp.Results, api.MintItem{Device: d, Verdict: "permit", Address: "10.0.0.1", Platform: "arista_eos",
				Username: "alice", Login: goodToken, ExpiresAt: "2099-01-01T00:00:00Z"})
		}
		_ = json.NewEncoder(w).Encode(resp)
	}
	args := append(append([]string{"workload", "token"}, workloadBroker(t, answer)...), "--json", "--", "leaf1")
	var o, e bytes.Buffer
	code := run(args, &o, &e)
	var got api.MintResponse
	if err := json.Unmarshal(o.Bytes(), &got); err != nil || code != 0 || rawForATerminal(o.String()) || got.Principal != text {
		t.Errorf("workload token --json: exit %d, %v, raw %v", code, err, rawForATerminal(o.String()))
	}
}
