//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unicode"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/clientkey"
	"github.com/blanketfish/port49/internal/userconfig"
)

// bad is text a broken broker could put in the field named by path: a title
// change, a cleared screen, an 8-bit CSI, a right-to-left override and a
// forged line. The path stays readable in it, so a print can be traced back.
func bad(path string) string {
	return "x\x1b]0;" + path + "\x07\x1b[2J\u009b\u202e\nport49: forged " + path
}

// poison sets every string that v holds to bad(its path), gives every empty
// slice one element and every nil pointer a value.
func poison(v reflect.Value, path string) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		poison(v.Elem(), path)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				poison(f, path+"."+v.Type().Field(i).Name)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		s := reflect.MakeSlice(v.Type(), 1, 1)
		poison(s.Index(0), path)
		v.Set(s)
	case reflect.String:
		v.SetString(bad(path))
	}
}

func poisoned[T any](name string) T {
	var v T
	poison(reflect.ValueOf(&v).Elem(), name)
	return v
}

// rawIn is what of a poisoned answer reached s unchanged: the kinds of
// character and the fields they came from.
func rawIn(s string) (kinds []string, fields []string) {
	if strings.ContainsAny(s, "\x1b\x07") {
		kinds = append(kinds, "ESC/BEL")
	}
	if strings.Contains(s, "\u009b") {
		kinds = append(kinds, "8-bit CSI")
	}
	if strings.Contains(s, "\u202e") {
		kinds = append(kinds, "right-to-left override")
	}
	if strings.Contains(s, "\nport49: forged ") {
		kinds = append(kinds, "forged line")
	}
	seen := map[string]bool{}
	for _, mark := range []string{"\x1b]0;", "\nport49: forged ", "\u009b\u202e"} {
		rest := s
		for {
			i := strings.Index(rest, mark)
			if i < 0 {
				break
			}
			rest = rest[i+len(mark):]
			if mark == "\u009b\u202e" { // the path comes after the forged line's words
				if j := strings.Index(rest, "forged "); j >= 0 && j < 20 {
					rest = rest[j+len("forged "):]
				}
			}
			end := strings.IndexFunc(rest, func(r rune) bool {
				return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_')
			})
			if end < 0 {
				end = len(rest)
			}
			if f := rest[:end]; f != "" && !seen[f] {
				seen[f] = true
				fields = append(fields, f)
			}
		}
	}
	sort.Strings(fields)
	return kinds, fields
}

type stubCase struct {
	name string
	args []string
	path string
	code int
	body any
}

func runStub(t *testing.T, c stubCase) (int, string, string) {
	t.Helper()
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
	code := run(c.args, &out, &errb)
	return code, out.String(), errb.String()
}

// 1. Every string of every answer the client reads from the agent, set to
// hostile text, one command at a time: what still reaches the terminal as it
// normalTexts are names a directory can really hold.
var normalTexts = []struct{ what, text string }{
	{"ASCII", "net-ops"},
	{"accents", "José Ñandú"},
	{"umlauts", "Zoë Müller-Lüdenscheid"},
	{"Polish", "Łukasz Żółć"},
	{"Vietnamese", "Nguyễn Thị Minh Khai"},
	{"a combining accent", "Jose\u0301"},
	{"Cyrillic", "Иванов Иван"},
	{"Greek", "Γιώργος"},
	{"Chinese", "王小明"},
	{"Japanese", "山田 太郎"},
	{"Korean", "김민준"},
	{"Arabic", "محمد بن سلمان"},
	{"Hebrew", "דוד בן-גוריון"},
	{"Thai", "สมชาย"},
	{"Bengali", "বাংলা"},
	{"emoji with a skin tone", "ops 👍🏽"},
	{"Persian with U+200C", "علی\u200cرضا"},
	{"Sinhala with U+200D", "ශ්\u200dරී ලංකා"},
	{"Marathi with U+200D", "दर्\u200dया"},
	{"emoji joined with U+200D", "devs 👩\u200d💻"},
	{"a soft hyphen", "netz\u00adwerk"},
	{"a group DN", "CN=Netzwerk-Betrieb,OU=Gruppen,DC=example,DC=com"},
	{"a group DN of 300 Cyrillic letters (about 600 bytes)", "CN=" + strings.Repeat("Сетевые администраторы,OU=", 12) + "Группы,DC=example,DC=com"},
	{"a group DN of 560 ASCII bytes", "CN=" + strings.Repeat("network-operations-team,OU=", 20) + "x,DC=example,DC=com"},
}

// 4. `--json` is what scripts and the Python library read. For normal text
// the answer must come out as the broker sent it.

// A token is text a person could type. One that is not is no token: it is
// refused whole, never cleaned and then printed or used.
func TestTokenPrintsOnlyATokenThatCanBeTyped(t *testing.T) {
	for name, change := range map[string]func(*api.MintItem){
		"login":     func(it *api.MintItem) { it.Login = bad("item.Login") },
		"a space":   func(it *api.MintItem) { it.Login = "TOKEN WITH SPACE" },
		"enable":    func(it *api.MintItem) { it.Enable = bad("item.Enable") },
		"non-ASCII": func(it *api.MintItem) { it.Login = "TOKEN\u00e9" },
		"DEL":       func(it *api.MintItem) { it.Login = "TOKEN\x7f" },
	} {
		item := api.MintItem{Device: "leaf1", Verdict: "permit", Address: "127.0.0.1", Username: "alice", Login: "LOGINTOKEN"}
		change(&item)
		for _, args := range [][]string{{"token", "leaf1"}, {"token", "--json", "leaf1"}} {
			code, out, errb := runStub(t, stubCase{"", args, "/token", 200, item})
			if kinds, _ := rawIn(out + errb); len(kinds) > 0 || code != 1 || strings.Contains(out, "TOKEN WITH") {
				t.Errorf("%s, %v: exit %d; on the terminal: %s; stdout %q", name, args, code, strings.Join(kinds, ", "), out)
			}
			if !strings.Contains(errb, "a token that is not text") {
				t.Errorf("%s, %v: stderr %q", name, args, errb)
			}
		}
		// port49 ssh, with the stand-in that only records its calls: no ssh is started.
		dev := startDeviceSSH(t, []string{"password"}, "LOGINTOKEN", 0)
		r := newSSHRig(t, dev, item, 0, dev.key)
		log := recordingSSH(t, r)
		code, out, errb := r.run(t, "leaf1")
		if kinds, _ := rawIn(out + errb); len(kinds) > 0 || code != 1 || recorded(log) != "" {
			t.Errorf("port49 ssh, %s: exit %d, ssh calls %q; on the terminal: %s", name, code, recorded(log), strings.Join(kinds, ", "))
		}
	}
}

// A refusal has four parts of text; all of them are made safe.
func TestEveryPartOfARefusalIsMadeSafe(t *testing.T) {
	type revoked struct {
		Subject string `json:"subject"`
		Serial  string `json:"serial"`
		List    string `json:"list"`
	}
	type refusal struct {
		Error     string   `json:"error"`
		Detail    string   `json:"detail,omitempty"`
		Revoked   *revoked `json:"revoked,omitempty"`
		Unchecked *string  `json:"unchecked,omitempty"`
	}
	unchecked := bad("refusal.Unchecked")
	for name, body := range map[string]refusal{
		"a revoked certificate": {Error: "broker_refused", Detail: "words",
			Revoked: &revoked{bad("refusal.Revoked.Subject"), bad("refusal.Revoked.Serial"), bad("refusal.Revoked.List")}},
		"a certificate that could not be checked": {Error: "broker_refused", Detail: "words", Unchecked: &unchecked},
	} {
		for _, args := range [][]string{{"token", "leaf1"}, {"token", "--json", "leaf1"}, {"identity"}, {"refresh"},
			{"explain", "--device", "leaf1"}} {
			code, out, errb := runStub(t, stubCase{"", args, "/" + args[0], 502, body})
			if kinds, fields := rawIn(out + errb); len(kinds) > 0 {
				t.Errorf("port49 %s, %s: exit %d; on the terminal: %s, from %s", strings.Join(args, " "), name, code,
					strings.Join(kinds, ", "), strings.Join(fields, ", "))
			}
		}
	}
}

// identity --json is the broker's answer, encoded and not changed: the names of
// people that need U+200C or U+200D, and long texts, come out as sent, as they do
// from `port49 workload identity --json`. The text form is made safe for a terminal.
func TestIdentityJSONIsTheBrokersAnswer(t *testing.T) {
	for _, n := range normalTexts {
		in := api.Identity{Principal: "user:alice@example.com", Method: "certificate", Groups: []string{n.text},
			GroupDNs: []string{n.text}, Grants: []api.IdentityGrant{}, API: []string{}}
		code, out, _ := runStub(t, stubCase{"", []string{"identity", "--json"}, "/identity", 200, in})
		var got api.Identity
		if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || len(got.Groups) != 1 || len(got.GroupDNs) != 1 {
			t.Errorf("%s: exit %d, %v", n.what, code, err)
			continue
		}
		if got.Groups[0] != n.text || got.GroupDNs[0] != n.text {
			t.Errorf("%s: a group of %d bytes came out as %.50q (%d bytes)", n.what, len(n.text), got.Groups[0], len(got.Groups[0]))
		}
	}
}

// With a hostile answer the text form is safe and the --json form is valid JSON.
func TestIdentityTextIsMadeSafeAndJSONIsValid(t *testing.T) {
	in := poisoned[api.Identity]("identity")
	code, out, errb := runStub(t, stubCase{"", []string{"identity"}, "/identity", 200, in})
	if kinds, _ := rawIn(out + errb); len(kinds) > 0 || code != 0 {
		t.Errorf("text form: exit %d, raw: %v", code, kinds)
	}
	_, out, _ = runStub(t, stubCase{"", []string{"identity", "--json"}, "/identity", 200, in})
	var got api.Identity
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Principal != in.Principal {
		t.Errorf("--json: %v, principal %q", err, got.Principal)
	}
}

// A value login compares with the person's own config comes from the agent as
// it was: a key reference with U+200C in a folder name, or a long one, still
// equals what it was made from.
func TestAStatusValueIsComparedAsItCame(t *testing.T) {
	for _, ref := range []string{
		"tpm:file=/home/u/keys/port49.tss",
		"tpm:file=/home/u/\u06a9\u0644\u06cc\u062f\u200c\u0647\u0627/port49.tss",
		"tpm:file=/home/u/" + strings.Repeat("d/", 1000) + "port49.tss",
	} {
		sock := agentStub(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(agent.Status{Broker: "https://broker.example:8443", KeyState: "present",
				KeyRef: clientkey.CanonicalRef(ref), CertFingerprint: ref})
		}))
		st, err := agent.NewClient(sock).Status(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if st.KeyRef != clientkey.CanonicalRef(ref) || st.CertFingerprint != ref {
			t.Errorf("a value of %d bytes did not come back as it was sent", len(ref))
		}
	}
}

// What login says of another agent's broker is made safe where it is printed.
func TestLoginSaysAnotherAgentsBrokerMadeSafe(t *testing.T) {
	home := privateDir(t)
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".port49")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	labConfig(t, dir, configBroker)
	t.Setenv(userconfig.EnvConfig, "")
	sock, _ := countingRefreshStub(t, agent.Status{Broker: bad("status.Broker")}, http.StatusOK, api.RefreshResponse{})
	t.Setenv("PORT49_TEST_AGENT_SOCKET", sock)
	var out, errb bytes.Buffer
	code := run([]string{"login"}, &out, &errb)
	if kinds, _ := rawIn(out.String() + errb.String()); len(kinds) > 0 || code != 1 || !strings.Contains(errb.String(), "an agent logged in to") {
		t.Errorf("exit %d, raw: %v, stderr %q", code, kinds, errb.String())
	}
}
