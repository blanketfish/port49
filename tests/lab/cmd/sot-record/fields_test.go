package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// kinds is each spelling with the recorder that run.sh makes for it.
var kinds = map[string]*recorder{
	"netbox":    {product: "netbox"},
	"nautobot":  {product: "nautobot"},
	"nautobot1": {product: "nautobot", legacy: true},
}

// Every object a step names by @step.id is one an earlier step makes, or the session would send null.
func TestEachFieldsStepNamesAnEarlierOne(t *testing.T) {
	ref := regexp.MustCompile(`@([a-z0-9_]+)\.id`)
	for kind, r := range kinds {
		if got := r.fieldsProduct(); got != kind {
			t.Fatalf("%s: fieldsProduct is %s", kind, got)
		}
		base := map[string]bool{}
		for _, s := range seedFor(r.product, r) {
			base[s.step] = true
		}
		made := map[string]bool{}
		steps := append(fieldsSeed(kind, seedFor(r.product, r)), r.vmWebhookSteps(kind, "http://127.0.0.1:1/", "s")...)
		for _, s := range steps {
			body, _ := json.Marshal(s.body)
			for _, m := range ref.FindAllStringSubmatch(s.path+string(body), -1) {
				if !made[m[1]] && !base[s.step] { // seedFor's own order is measured already
					t.Errorf("%s: %s names %s, which no earlier step makes", kind, s.step, m[1])
				}
			}
			if made[s.step] {
				t.Errorf("%s: two steps are called %s", kind, s.step)
			}
			made[s.step] = true
		}
		for _, need := range []string{"tenant", "cluster", "cluster_bare", "vm", "vm_bare", "vm_same_name", "vm_primary", "device_bare"} {
			if !made[need] {
				t.Errorf("%s: no step %s", kind, need)
			}
		}
	}
}

// The messages are the products' own, as fixtures/ and l30/ recorded them.
func TestAQueryIsAskedAgainWithoutWhatWasRefused(t *testing.T) {
	refuse := func(query, name, message string) string {
		at := strings.Index(query, name) + 1
		return fmt.Sprintf(`{"errors":[{"message":%q,"locations":[{"line":1,"column":%d}]}]}`, message, at)
	}
	for _, c := range []struct{ query, at, message, want string }{
		{`{ cluster_list { id site { slug } name } }`, "site", `Cannot query field 'site' on type 'ClusterType'.`, `{ cluster_list { id name } }`},
		{`{ a { id site { x { y } } name } }`, "site", `Cannot query field "site" on type "A".`, `{ a { id name } }`},
		{`{ a { id platform { slug } name } }`, "slug", `Cannot query field "slug" on type "PlatformType".`, `{ a { id name } }`},
		{`{ a { id status { name } } }`, "{ name }", `Field 'status' must not have a selection since type 'String!' has no subfields.`, `{ a { id status } }`},
		{`{ device_list(pagination: {offset: 0, limit: 50}) { id name } }`, "pagination", `Unknown argument 'pagination' on field 'Query.device_list'. Did you mean 'position'?`, `{ device_list { id name } }`},
		{`{ a { id } }`, "id", `Cannot query field 'id' on type 'A'.`, ``},
		{`{ a { id } }`, "id", `You do not have permission`, ``},
	} {
		if got := withoutRefused(c.query, []byte(refuse(c.query, c.at, c.message))); got != c.want {
			t.Errorf("%s\nrefused: %s\ngot  %q\nwant %q", c.query, c.message, got, c.want)
		}
	}
	// Two refusals in one answer.
	q := `{ a { id site { slug } device_role { slug } name } }`
	body := fmt.Sprintf(`{"errors":[{"message":"Cannot query field 'site' on type 'A'.","locations":[{"column":%d}]},`+
		`{"message":"Cannot query field 'device_role' on type 'A'.","locations":[{"column":%d}]}]}`,
		strings.Index(q, "site")+1, strings.Index(q, "device_role")+1)
	if got := withoutRefused(q, []byte(body)); got != `{ a { id name } }` {
		t.Errorf("two refusals: %q", got)
	}
}

// A background job may save an object between two reads, as Nautobot 1.6 does after a custom field is made. Only the time
// then differs, and no permission hid anything. A time that is missing still counts.
func TestDifferenceLeavesOutATimeThatMoved(t *testing.T) {
	want := json.RawMessage(`{"results":[{"id":1,"last_updated":"2026-12-18T16:10:07Z"}]}`)
	for got, n := range map[string]int{
		`{"results":[{"id":1,"last_updated":"2026-12-18T16:10:11Z"}]}`: 0,
		`{"results":[{"id":1,"last_updated":null}]}`:                   1,
		`{"results":[{"id":1}]}`:                                       1,
	} {
		if d := difference(want, json.RawMessage(got)); len(d) != n {
			t.Errorf("%s: %v", got, d)
		}
	}
}

func TestDifferenceNamesWhatAPermissionHides(t *testing.T) {
	want := `{"count":2,"results":[{"id":1,"name":"a","tenant":{"slug":"blue"},"tags":[{"id":7}]},{"id":2,"name":"b","tenant":null,"tags":[]}]}`
	for _, c := range []struct {
		got  string
		diff map[string]map[string]int
	}{
		{want, map[string]map[string]int{}},
		{`{"count":2,"results":[{"id":1,"name":"a","tenant":null,"tags":[]},{"id":2,"name":"b","tenant":null,"tags":[]}]}`,
			map[string]map[string]int{".results[].tenant": {"null": 1}, ".results[].tags": {"empty": 1}}},
		{`{"count":1,"results":[{"id":2,"name":"b","tags":[]}]}`,
			map[string]map[string]int{".count": {"changed": 1}, ".results[]": {"missing": 1}, ".results[].tenant": {"missing": 1}}},
		{`{"detail":"no"}`, map[string]map[string]int{".count": {"missing": 1}, ".results": {"missing": 1}, ".detail": {"extra": 1}}},
	} {
		if got := difference(json.RawMessage(want), json.RawMessage(c.got)); !reflect.DeepEqual(got, c.diff) {
			t.Errorf("%s\ngot  %v\nwant %v", c.got, got, c.diff)
		}
	}
}

func secretHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// fakeProduct takes every call, and echoes each credential it was sent into its answer, as a
// careless product could. The view-only token can't write.
type fakeProduct struct {
	mu      sync.Mutex
	n       int
	issue   string
	secrets map[string]bool
	asView  int
	admin   string         // when set, every token but this one and issue gets 401
	limits  map[string]any // the last body sent to each permission
	uwsgi   bool           // drop a request whose headers pass 4096 bytes, as Nautobot's own uwsgi.ini does
}

// dropped closes the connection without an answer when uWSGI would: its block holds the query twice.
func (f *fakeProduct) dropped(w http.ResponseWriter, req *http.Request) bool {
	if !f.uwsgi || len(req.RequestURI)+len(req.URL.RawQuery)+400 <= 4096 {
		return false
	}
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		conn.Close()
	}
	return true
}

func (f *fakeProduct) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(req.Body)
	if f.dropped(w, req) {
		return
	}
	_, token, _ := strings.Cut(req.Header.Get("Authorization"), " ")
	f.secrets[token] = true
	view := token == f.issue
	if view {
		f.asView++
	}
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	if p, ok := body["password"].(string); ok {
		f.secrets[p] = true
	}
	f.n++
	answer := map[string]any{"id": f.n, "echo": string(raw) + " " + token}
	if req.Method == "GET" {
		answer["id"] = 0 // the same question has the same answer
	}
	status := http.StatusOK
	if req.Method == "PATCH" && strings.Contains(req.URL.Path, "/users/permissions/") && f.limits != nil {
		f.limits[req.URL.Path] = body
	}
	switch {
	case f.admin != "" && !view && token != f.admin:
		status = http.StatusUnauthorized
	case strings.HasSuffix(req.URL.Path, "/graphql/"):
		answer = map[string]any{"data": map[string]any{"list": []any{map[string]any{"id": 1, "name": token}}}}
	case req.Method == "PATCH" && view:
		status = http.StatusForbidden
	case req.Method == "POST":
		status = http.StatusCreated
		if strings.HasSuffix(req.URL.Path, "/users/tokens/") {
			answer["key"] = f.issue
		}
		var many []any
		if json.Unmarshal(raw, &many) == nil {
			w.WriteHeader(status)
			_, _ = w.Write(raw)
			return
		}
	case req.URL.Query().Get("username") != "":
		answer = map[string]any{"results": []any{map[string]any{"id": 9}}}
	case req.Method == "GET" && req.URL.Query().Get("limit") == "1":
		answer = map[string]any{"count": 2, "results": []any{map[string]any{"id": 1}}}
	case req.Method == "GET" && strings.Contains(req.URL.RawQuery, "limit=50") && req.URL.Query().Get("offset") == "":
		answer = map[string]any{"count": 60, "next": "http://" + req.Host + req.URL.Path + "?limit=50&offset=50", "results": []any{map[string]any{"id": 1}}}
	}
	w.Header().Set("X-Echo", token)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(answer)
}

// The whole session against a product that echoes what it is sent: no token and no password reaches
// a file, whether the API issued the token or run.sh made it.
func TestAFieldsSessionWritesNoCredential(t *testing.T) {
	for kind, like := range kinds {
		t.Run(kind, func(t *testing.T) {
			view, admin := secretHex(t), secretHex(t)
			fake := &fakeProduct{issue: view, secrets: map[string]bool{}}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			t.Setenv(viewTokenEnv, "")
			if like.product == "nautobot" {
				t.Setenv(viewTokenEnv, view)
			}
			r := &recorder{base: srv.URL, token: admin, scheme: "Token", product: like.product, legacy: like.legacy,
				out: t.TempDir(), client: srv.Client(), ids: map[string]any{}, secrets: credentialParts(admin), hosts: []string{u.Host}}
			problems, hooks := r.fields("/graphql/", "http://127.0.0.1:1/", "public")
			r.write("webhooks.json", hooks)
			if len(problems) != 0 {
				t.Errorf("problems: %q", problems)
			}

			if like.product == "netbox" && len(fake.secrets) != 3 {
				t.Fatalf("the fake saw %d credentials, want the two tokens and the password", len(fake.secrets))
			}
			files, _ := filepath.Glob(filepath.Join(r.out, "*.json"))
			if len(files) != 6 {
				t.Fatalf("files: %v", files)
			}
			for _, f := range files {
				b, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				for s := range fake.secrets {
					if strings.Contains(string(b), s) {
						t.Errorf("%s holds a credential", filepath.Base(f))
					}
				}
			}

			var got struct {
				Runs  []permissionRun
				Write exchange
			}
			b, _ := os.ReadFile(filepath.Join(r.out, "permissions.json"))
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if want := len(fieldsPermissions(kind)) + 3; len(got.Runs) != want || got.Write.Status != 403 {
				t.Errorf("%d runs, want %d; the write answered %d", len(got.Runs), want, got.Write.Status)
			}
			reads := len(fieldsQueries(kind)) + len(fieldsPaths(kind))
			if want := len(got.Runs)*reads + 2; fake.asView != want {
				t.Errorf("%d calls with the view-only token, want %d", fake.asView, want)
			}
		})
	}
}

// Every object a step, a path or a limit of the limits session names is one that an earlier step makes.
func TestTheLimitsSessionNamesWhatItMade(t *testing.T) {
	ref := regexp.MustCompile(`@([a-z0-9_]+)\.id`)
	for kind, r := range kinds {
		base, made := map[string]bool{}, map[string]bool{}
		for _, s := range seedFor(r.product, r) {
			base[s.step] = true
		}
		for _, s := range limitsSeed(kind, seedFor(r.product, r)) {
			body, _ := json.Marshal(s.body)
			for _, m := range ref.FindAllStringSubmatch(s.path+string(body), -1) {
				if !made[m[1]] && !base[s.step] {
					t.Errorf("%s: %s names %s, which no earlier step makes", kind, s.step, m[1])
				}
			}
			if made[s.step] {
				t.Errorf("%s: two steps are called %s", kind, s.step)
			}
			made[s.step] = true
		}
		names := map[string]bool{}
		for _, rd := range limitsPaths(kind) {
			for _, m := range ref.FindAllStringSubmatch(rd.path, -1) {
				if !made[m[1]] {
					t.Errorf("%s: %s names %s, which no step makes", kind, rd.path, m[1])
				}
			}
			if names[rd.name] {
				t.Errorf("%s: two reads are called %s", kind, rd.name)
			}
			names[rd.name] = true
		}
		for _, l := range limitCases(kind) {
			for objectType := range l.change {
				if !slices.Contains(fieldsPermissions(kind), objectType) {
					t.Errorf("%s: %s changes %s, which the user never has", kind, l.name, objectType)
				}
			}
		}
	}
}

// Each limit of the limits session is put back before the next one, every case is recorded, and no
// credential reaches a file, the made-up wrong one included.
func TestALimitsSessionPutsEachPermissionBack(t *testing.T) {
	for kind, like := range kinds {
		t.Run(kind, func(t *testing.T) {
			view, admin := secretHex(t), secretHex(t)
			fake := &fakeProduct{issue: view, admin: admin, secrets: map[string]bool{}, limits: map[string]any{},
				uwsgi: like.product == "nautobot"}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			t.Setenv(viewTokenEnv, "")
			if like.product == "nautobot" {
				t.Setenv(viewTokenEnv, view)
			}
			r := &recorder{base: srv.URL, token: admin, scheme: "Token", product: like.product, legacy: like.legacy,
				out: t.TempDir(), client: srv.Client(), ids: map[string]any{}, secrets: credentialParts(admin), hosts: []string{u.Host}}
			if problems := r.limits("/graphql/"); len(problems) != 0 {
				t.Errorf("problems: %q", problems)
			}
			if len(fake.limits) == 0 {
				t.Error("no permission was limited")
			}
			for path, last := range fake.limits {
				want := map[string]any{"enabled": true, "constraints": nil}
				if !reflect.DeepEqual(last, want) {
					t.Errorf("%s was left at %v", path, last)
				}
			}
			files, _ := filepath.Glob(filepath.Join(r.out, "*.json"))
			if len(files) != 4 {
				t.Errorf("files: %v", files)
			}
			for _, f := range files {
				b, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				for s := range fake.secrets {
					if s != "" && strings.Contains(string(b), s) {
						t.Errorf("%s holds a credential", filepath.Base(f))
					}
				}
			}
			var got struct{ Cases []limitCase }
			b, _ := os.ReadFile(filepath.Join(r.out, "limits.json"))
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if want := len(limitCases(kind)) + 3; len(got.Cases) != want {
				t.Errorf("%d cases, want %d", len(got.Cases), want)
			}
			for _, a := range got.Cases[0].Answers {
				if dropped := fake.uwsgi && a.Read == "rest_fifty_ids"; dropped != (a.Status == 0) ||
					dropped && !strings.Contains(string(a.Body), "no answer: EOF") {
					t.Errorf("%s: status %d, %s", a.Read, a.Status, a.Body)
				}
				if len(a.Body) == 0 {
					t.Errorf("%s: the answer with every permission is not recorded in full", a.Read)
				}
			}
		})
	}
}

// A request with no answer ends the run with its step, method and path, and no credential.
func TestARequestWithNoAnswerIsNamed(t *testing.T) {
	const child = "SOT_RECORD_TEST_DROP"
	if base := os.Getenv(child); base != "" {
		r := &recorder{base: base, token: "lab-secret-value", scheme: "Token", client: http.DefaultClient, secrets: []string{"lab-secret-value"}}
		r.call("a step", "GET", "/api/dcim/devices/?name=lab-secret-value", nil)
		return
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	defer srv.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestARequestWithNoAnswerIsNamed$")
	cmd.Env = append(os.Environ(), child+"="+srv.URL)
	out, err := cmd.CombinedOutput()
	if err == nil || string(out) != "sot-record: STOPPED: a step: GET /api/dcim/devices/?name=<redacted>: no answer: EOF\n" {
		t.Errorf("%v: %q", err, out)
	}
}

// A product that takes a wrong token, or a permission that doesn't come back, is said.
func TestALimitsSessionSaysWhatWentWrong(t *testing.T) {
	view, admin := secretHex(t), secretHex(t)
	fake := &fakeProduct{issue: view, secrets: map[string]bool{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	r := &recorder{base: srv.URL, token: admin, scheme: "Token", product: "netbox",
		out: t.TempDir(), client: srv.Client(), ids: map[string]any{}, secrets: credentialParts(admin)}
	if got := strings.Join(r.limits("/graphql/"), "\n"); !strings.Contains(got, "a wrong token") {
		t.Errorf("a wrong token was answered 200 and nothing said so: %q", got)
	}
}
