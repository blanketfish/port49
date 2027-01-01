package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/broker/api"
)

// hostile is text a broken broker could send: a title change, a cleared screen,
// and a forged line.
const hostile = "x\x1b]0;title\x07\x1b[2J\nport49: forged line"

func noEscapes(t *testing.T, what string, streams ...string) {
	t.Helper()
	for _, s := range streams {
		// explain's text keeps its lines, so a line break there is no forgery.
		forged := what != "explain, text" && strings.Contains(s, "\nport49: forged line")
		if strings.ContainsAny(s, "\x1b\x07") || forged {
			t.Errorf("%s: a control character or a forged line reached the terminal: %q", what, s)
		}
	}
}

// What the broker says is made safe where the client reads the agent's answer,
// so no command prints a control character from it.
func TestTheBrokersTextReachesNoTerminalWithControlCharacters(t *testing.T) {
	refuse := api.Error{Error: "bad_request", Detail: hostile}
	for name, c := range map[string]struct {
		args []string
		path string
		code int
		body any
	}{
		"token, item detail":    {[]string{"token", "leaf1"}, "/token", 200, api.MintItem{Device: "leaf1", Error: "broker_error", Detail: hostile}},
		"token, deny detail":    {[]string{"token", "leaf1"}, "/token", 200, api.MintItem{Device: "leaf1", Verdict: "deny", Reason: "session_expired", Detail: hostile}},
		"token, refusal":        {[]string{"token", "leaf1"}, "/token", 400, refuse},
		"token --json, refusal": {[]string{"token", "--json", "leaf1"}, "/token", 400, refuse},
		"ssh, item detail":      {[]string{"ssh", "leaf1"}, "/token", 200, api.MintItem{Device: "leaf1", Error: "broker_error", Detail: hostile}},
		"identity, group":       {[]string{"identity"}, "/identity", 200, api.Identity{Principal: "a@example.com", Groups: []string{hostile}}},
		"identity, principal":   {[]string{"identity"}, "/identity", 200, api.Identity{Principal: hostile}},
		"identity --json":       {[]string{"identity", "--json"}, "/identity", 200, api.Identity{Principal: hostile, Groups: []string{hostile}}},
		"identity, refusal":     {[]string{"identity"}, "/identity", 400, refuse},
		"refresh, refusal":      {[]string{"refresh"}, "/refresh", 400, refuse},
		"explain, text":         {[]string{"explain", "--device", "leaf1"}, "/explain", 200, api.ExplainResponse{Text: hostile, Verdict: "deny"}},
		"explain, refusal":      {[]string{"explain", "--device", "leaf1"}, "/explain", 400, refuse},
		"logout, refusal":       {[]string{"logout"}, "/logout", 400, refuse},
	} {
		t.Run(name, func(t *testing.T) {
			sock := agentStub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != c.path {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(api.Error{Error: "not_found"})
					return
				}
				w.WriteHeader(c.code)
				_ = json.NewEncoder(w).Encode(c.body)
			}))
			t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
			var out, errb bytes.Buffer
			run(c.args, &out, &errb)
			noEscapes(t, name, out.String(), errb.String())
			if strings.Contains(strings.Join(c.args, " "), "--json") && c.code == 200 {
				var v any
				if err := json.Unmarshal(out.Bytes(), &v); err != nil {
					t.Errorf("--json is not valid JSON: %v: %q", err, out.String())
				}
			}
		})
	}
}

// explain keeps its lines, each made safe.
func TestExplainKeepsItsLines(t *testing.T) {
	sock := agentStub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(api.ExplainResponse{Text: "first line\nsecond\x1b[2J line\nthird\n"})
	}))
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	var out, errb bytes.Buffer
	if code := run([]string{"explain", "--device", "leaf1"}, &out, &errb); code != 0 ||
		out.String() != "first line\nsecond?[2J line\nthird\n" {
		t.Fatalf("code %d stdout %q stderr %q", code, out.String(), errb.String())
	}
}
