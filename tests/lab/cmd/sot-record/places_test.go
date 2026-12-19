package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every object a step, a path or a change of the places session names is one that an earlier step makes, and every limit is of an
// object type the user has a permission for. A change names nothing that an earlier change deleted.
func TestThePlacesSessionNamesWhatItMade(t *testing.T) {
	ref := regexp.MustCompile(`@([a-z0-9_]+)\.id`)
	for kind, r := range kinds {
		base, made := map[string]bool{}, map[string]bool{}
		for _, s := range seedFor(r.product, r) {
			base[s.step] = true
		}
		check := func(who, text string) {
			for _, m := range ref.FindAllStringSubmatch(text, -1) {
				if !made[m[1]] {
					t.Errorf("%s: %s names %s, which isn't there", kind, who, m[1])
				}
			}
		}
		for _, s := range placesSeed(kind, seedFor(r.product, r)) {
			body, _ := json.Marshal(s.body)
			if !base[s.step] { // seedFor's own order is measured already
				check(s.step, s.path+string(body))
			}
			if made[s.step] {
				t.Errorf("%s: two steps are called %s", kind, s.step)
			}
			made[s.step] = true
		}
		names := map[string]bool{}
		for _, rd := range slices.Concat(placesQueries(kind), scopeQueries(kind), placesPaths(kind)) {
			check(rd.path, rd.path)
			if names[rd.name] {
				t.Errorf("%s: two reads are called %s", kind, rd.name)
			}
			names[rd.name] = true
		}
		limits := map[string]bool{}
		for _, l := range placesLimits(kind) {
			if limits[l.name] {
				t.Errorf("%s: two limits are called %s", kind, l.name)
			}
			limits[l.name] = true
			for objectType := range l.change {
				if !slices.Contains(placesPermissions(kind), objectType) {
					t.Errorf("%s: %s changes %s, which the user never has", kind, l.name, objectType)
				}
			}
		}
		if kind != "netbox" {
			continue
		}
		for _, path := range placesCounts() {
			check(path, path)
		}
		for _, s := range placesChanges() {
			if s.step == "delete_outer_region_again" {
				continue
			}
			check(s.step, s.path)
			if s.method == "DELETE" {
				delete(made, ref.FindStringSubmatch(s.path)[1])
			}
		}
	}
}

func placesRecorder(t *testing.T, like *recorder, fake http.Handler, view, admin string) *recorder {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	t.Setenv(viewTokenEnv, "")
	if like.product == "nautobot" {
		t.Setenv(viewTokenEnv, view)
	}
	return &recorder{base: srv.URL, token: admin, scheme: "Token", product: like.product, legacy: like.legacy,
		out: t.TempDir(), client: srv.Client(), ids: map[string]any{}, secrets: credentialParts(admin), hosts: []string{u.Host}}
}

func readRecording(t *testing.T, r *recorder, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.out, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// The whole session against a product that echoes what it is sent: every file is there, each permission is put back, and no
// credential reaches a file.
func TestAPlacesSessionRecordsEverything(t *testing.T) {
	for kind, like := range kinds {
		t.Run(kind, func(t *testing.T) {
			view, admin := secretHex(t), secretHex(t)
			fake := &fakeProduct{issue: view, admin: admin, secrets: map[string]bool{}, limits: map[string]any{}}
			r := placesRecorder(t, like, fake, view, admin)
			if problems := r.places("/graphql/"); len(problems) != 0 {
				t.Errorf("problems: %q", problems)
			}

			// The limit "virtual machines alone" turns off the ones that no other limit changes.
			if len(fake.limits) != len(placesPermissions(kind)) {
				t.Errorf("%d permissions were changed, want each of %v", len(fake.limits), placesPermissions(kind))
			}
			for path, last := range fake.limits {
				if want := map[string]any{"enabled": true, "constraints": nil}; !reflect.DeepEqual(last, want) {
					t.Errorf("%s was left at %v", path, last)
				}
			}

			files, _ := filepath.Glob(filepath.Join(r.out, "*.json"))
			want := []string{"graphql.json", "places.json", "seed.json"}
			if kind == "netbox" {
				want = []string{"changes.json", "counts.json", "graphql.json", "places.json", "seed.json"}
			}
			var got []string
			for _, f := range files {
				got = append(got, filepath.Base(f))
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
			if !slices.Equal(got, want) {
				t.Errorf("files: %v, want %v", got, want)
			}

			var recorded struct{ Cases []limitCase }
			readRecording(t, r, "places.json", &recorded)
			if want := len(placesLimits(kind)) + 3; len(recorded.Cases) != want {
				t.Errorf("%d cases, want %d", len(recorded.Cases), want)
			}
			reads := len(placesQueries(kind)) + len(scopeQueries(kind)) + 2 + len(placesPaths(kind))
			for _, c := range recorded.Cases {
				if len(c.Answers) != reads {
					t.Errorf("%s: %d answers, want %d", c.Case, len(c.Answers), reads)
				}
			}

			var tries []exchange
			readRecording(t, r, "graphql.json", &tries)
			id, _ := r.lookup("vm.id")
			byIDs := map[string]string{}
			for _, x := range tries {
				var sent struct{ Query string }
				_ = json.Unmarshal(x.Request, &sent)
				if head, _, ok := strings.Cut(sent.Query, ") {"); ok && strings.Contains(head, "virtual_machine(") {
					byIDs[head] = x.Step
				}
			}
			for _, x := range []any{id, goneID(kind, 0)} {
				arg, _ := json.Marshal(x)
				if kind == "netbox" {
					arg = []byte(strings.Trim(string(arg), `"`))
				} else if arg[0] != '"' {
					arg = []byte(`"` + string(arg) + `"`)
				}
				if byIDs["{ virtual_machine(id: "+string(arg)] == "" {
					t.Errorf("nobody asked for virtual machine %s by its id: %v", arg, byIDs)
				}
			}
			if kind != "netbox" {
				return
			}
			var changes []placeChange
			readRecording(t, r, "changes.json", &changes)
			if len(changes) != len(placesChanges()) {
				t.Fatalf("%d changes, want %d", len(changes), len(placesChanges()))
			}
			for _, c := range changes {
				if want := len(placesQueries(kind)) + len(scopeQueries(kind)) + len(placesLists()); len(c.Reads) != want {
					t.Errorf("%s: %d reads after it, want %d", c.Change.Step, len(c.Reads), want)
				}
			}
		})
	}
}

// refuses answers 400 where path matches and asks the fake otherwise.
type refuses struct {
	*fakeProduct
	path *regexp.Regexp
}

func (f refuses) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if f.path.MatchString(req.Method + " " + req.URL.Path) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"detail": "no"}`))
		return
	}
	f.fakeProduct.ServeHTTP(w, req)
}

// What a release refuses is said, and the rest is still recorded.
func TestAPlacesSessionSaysWhatWasRefused(t *testing.T) {
	for what, c := range map[string]struct{ path, want string }{
		"a region":          {`POST /api/dcim/regions/`, "region_2 was refused (400)"},
		"a delete":          {`DELETE /api/dcim/site-groups/`, "delete_inner_group was refused (400)"},
		"GraphQL":           {`POST /graphql/`, "GraphQL regions was refused in every form"},
		"a virtual machine": {`POST /api/virtualization/virtual-machines/`, "fw-01 was not created"},
	} {
		view, admin := secretHex(t), secretHex(t)
		fake := &fakeProduct{issue: view, admin: admin, secrets: map[string]bool{}}
		r := placesRecorder(t, kinds["netbox"], refuses{fake, regexp.MustCompile(c.path)}, view, admin)
		if got := strings.Join(r.places("/graphql/"), "\n"); !strings.Contains(got, c.want) {
			t.Errorf("%s was refused, and nothing said %q: %s", what, c.want, got)
		}
		if _, err := os.Stat(filepath.Join(r.out, "changes.json")); (err == nil) != (what != "a virtual machine") {
			t.Errorf("%s was refused: changes.json: %v", what, err)
		}
	}
}

// Two things may be refused with nothing to look at: a second region with a slug that is there already, and the scope of a cluster,
// which 3.7 doesn't have. A scope that was refused is in graphql.json and is not asked again.
func TestAPlacesSessionTakesSomeRefusalsAsAnswers(t *testing.T) {
	view, admin := secretHex(t), secretHex(t)
	fake := &fakeProduct{issue: view, admin: admin, secrets: map[string]bool{}}
	r := placesRecorder(t, kinds["netbox"], olderNetBox{fake}, view, admin)
	if problems := r.places("/graphql/"); len(problems) != 0 {
		t.Errorf("problems: %q", problems)
	}
	var recorded struct{ Cases []limitCase }
	readRecording(t, r, "places.json", &recorded)
	for _, a := range recorded.Cases[0].Answers {
		if strings.HasSuffix(a.Read, "_scope") {
			t.Errorf("%s was refused and is asked again", a.Read)
		}
	}
	var tries []exchange
	readRecording(t, r, "graphql.json", &tries)
	if !slices.ContainsFunc(tries, func(x exchange) bool { return x.Step == "clusters_scope_0" && x.Status == 400 }) {
		t.Error("the refusal of a cluster's scope isn't recorded")
	}
}

// olderNetBox refuses a slug that another region or group has, and a cluster's scope.
type olderNetBox struct{ *fakeProduct }

func (f olderNetBox) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	if strings.Contains(string(body), "Amsterdam in apac") || strings.Contains(string(body), "Edge small in test") ||
		strings.Contains(string(body), "... on RegionType") {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errors": [{"message": "Unknown type 'RegionType'."}]}`))
		return
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	f.fakeProduct.ServeHTTP(w, req)
}
