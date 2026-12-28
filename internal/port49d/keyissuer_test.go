package port49d

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/issuer"
)

// None of these tests prints a key: a check on key bytes is a boolean.

type issuingCARun struct {
	t        *testing.T
	secrets  []string // every secret value seen, to look for in what was printed
	terminal bool
}

// run is `port49d key issuing-ca ARGS` with in as standard input.
func (r *issuingCARun) run(in string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	was := stdoutIsTerminal
	r.t.Cleanup(func() { stdoutIsTerminal = was })
	stdoutIsTerminal = func(io.Writer) bool { return r.terminal }
	var out, errb bytes.Buffer
	code = keyCmdWith(append([]string{"issuing-ca"}, args...), &out, &errb, keyEnv{in: strings.NewReader(in), stop: func() bool { return false }})
	return out.String(), errb.String(), code
}

// remember notes the key and its base64, so that no output may hold them.
func (r *issuingCARun) remember(set issuer.Set) {
	for _, name := range []string{issuer.KeyFile, issuer.NextKeyFile} {
		if b := set[name]; len(b) > 0 {
			r.secrets = append(r.secrets, base64.StdEncoding.EncodeToString(b))
			for _, line := range strings.Split(string(b), "\n") {
				if len(line) > 20 {
					r.secrets = append(r.secrets, line)
				}
			}
		}
	}
}

// quiet fails when text holds a PEM key, a line of one or its base64.
func (r *issuingCARun) quiet(what, text string) {
	r.t.Helper()
	if strings.Contains(text, "PRIVATE KEY") {
		r.t.Errorf("%s holds a PEM key header", what)
	}
	for _, s := range r.secrets {
		if strings.Contains(text, s) {
			r.t.Errorf("%s holds a line of a key or its base64", what)
		}
	}
}

func (r *issuingCARun) decode(out string) (doc map[string]any, set issuer.Set) {
	r.t.Helper()
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		r.t.Fatalf("the output is not JSON: %v", err)
	}
	set = issuer.Set{}
	data, _ := doc["data"].(map[string]any)
	for name, v := range data {
		b, err := base64.StdEncoding.DecodeString(v.(string))
		if err != nil {
			r.t.Fatalf("%s: %v", name, err)
		}
		set[name] = b
	}
	r.remember(set)
	return doc, set
}

func loadSet(set issuer.Set) *issuer.CA {
	ca, _ := issuer.Load(issuer.Mem(set), time.Now())
	return ca
}

// The way from new to finish through a Secret as kubectl gets it: what kubectl replace needs stays (above all
// resourceVersion), what it must not keep goes (the annotation that can hold the old key).
func TestIssuingCAFromNewToFinishThroughASecret(t *testing.T) {
	r := &issuingCARun{t: t}
	out, errs, code := r.run("", "new")
	if code != 0 || errs == "" {
		t.Fatalf("new: %d %q", code, errs)
	}
	doc, set := r.decode(out)
	meta := doc["metadata"].(map[string]any)
	if doc["apiVersion"] != "v1" || doc["kind"] != "Secret" || doc["type"] != "Opaque" || meta["name"] != "port49-issuing-ca" {
		t.Fatalf("new: not a Secret named port49-issuing-ca: %v", doc)
	}
	if _, has := meta["namespace"]; has {
		t.Error("the manifest names a namespace, so kubectl -n can't decide")
	}
	if ca := loadSet(set); ca.Unavailable != nil || len(ca.Trusted) != 1 {
		t.Fatalf("the manifest is not a usable CA: %v", ca.Unavailable)
	}
	r.quiet("stderr of new", errs)

	// What the cluster adds, and an entry that is not the CA's.
	meta["resourceVersion"], meta["uid"] = "4711", "u-1"
	meta["labels"] = map[string]any{"app": "port49"}
	meta["annotations"] = map[string]any{"kubectl.kubernetes.io/last-applied-configuration": "{\"old\":\"state\"}", "keep": "me"}
	doc["data"].(map[string]any)["other"] = base64.StdEncoding.EncodeToString([]byte("not the CA's"))
	doc["immutable"] = false
	feed := func(d map[string]any) string { b, _ := json.Marshal(d); return string(b) }

	var prev issuer.Set
	for i, step := range []string{"stage", "switch", "finish"} {
		out, errs, code = r.run(feed(doc), step)
		if code != 0 {
			t.Fatalf("%s: %d %q", step, code, errs)
		}
		r.quiet("stderr of "+step, errs)
		if strings.Contains(errs, "older versions") {
			t.Errorf("%s for a Kubernetes Secret talks of a secrets manager:\n%s", step, errs)
		}
		if !strings.Contains(errs, "sha256:") {
			t.Errorf("%s says no fingerprint:\n%s", step, errs)
		}
		doc, set = r.decode(out)
		meta = doc["metadata"].(map[string]any)
		ann, _ := meta["annotations"].(map[string]any)
		if meta["resourceVersion"] != "4711" || meta["uid"] != "u-1" || meta["labels"].(map[string]any)["app"] != "port49" ||
			ann["keep"] != "me" || doc["immutable"] != false {
			t.Errorf("%s dropped what kubectl replace needs: %v", step, meta)
		}
		if _, has := ann["kubectl.kubernetes.io/last-applied-configuration"]; has {
			t.Errorf("%s kept the annotation that can hold the old key", step)
		}
		if string(set["other"]) != "not the CA's" {
			t.Errorf("%s changed an entry that is not the CA's", step)
		}
		ca := loadSet(set)
		want := []int{2, 2, 1}[i]
		if ca.Unavailable != nil || len(ca.Trusted) != want {
			t.Errorf("%s: unavailable %v, %d trusted, want %d", step, ca.Unavailable, len(ca.Trusted), want)
		}
		prev = set
	}
	if _, has := prev[issuer.PreviousCertFile]; has {
		t.Error("previous is still there after finish")
	}
	// Run again: it says it was done, changes nothing and exits 0 (TestAStepRunAgainSaysSoChangesNothingAndExitsZero looks at the files).
	if out, errs, code = r.run(feed(doc), "finish"); code != 0 || out == "" || !strings.Contains(errs, "nothing to finish") {
		t.Errorf("finish again: %d, stdout %q, stderr %q", code, out, errs)
	}
}

// The same way as flat JSON, the form of a secret in a secrets manager.
func TestIssuingCAFromNewToFinishAsFlatJSON(t *testing.T) {
	r := &issuingCARun{t: t}
	out, _, code := r.run("", "new", "--json")
	if code != 0 {
		t.Fatal(code)
	}
	for i, step := range []string{"stage", "switch", "finish"} {
		var flat map[string]string
		if err := json.Unmarshal([]byte(out), &flat); err != nil {
			t.Fatalf("not flat JSON of text: %v", err)
		}
		flat["unrelated"] = "kept"
		set := issuer.Set{}
		for n, v := range flat {
			set[n] = []byte(v)
		}
		r.remember(set)
		in, _ := json.Marshal(flat)
		var errs string
		if out, errs, code = r.run(string(in), step); code != 0 {
			t.Fatalf("%s: %d %q", step, code, errs)
		}
		r.quiet("stderr of "+step, errs)
		// A secrets manager may keep older versions, and the old key is in them: the step says so, and finish names what to destroy.
		if step != "stage" && !strings.Contains(errs, "keeps older versions") && !strings.Contains(errs, "destroy the older versions") {
			t.Errorf("%s for a secrets manager does not say that older versions hold the old key:\n%s", step, errs)
		}
		var after map[string]string
		if err := json.Unmarshal([]byte(out), &after); err != nil || after["unrelated"] != "kept" {
			t.Fatalf("%s: %v %v", step, err, after)
		}
		got := issuer.Set{}
		for n, v := range after {
			got[n] = []byte(v)
		}
		if ca := loadSet(got); ca.Unavailable != nil || len(ca.Trusted) != []int{2, 2, 1}[i] {
			t.Errorf("%s: unavailable %v, %d trusted", step, ca.Unavailable, len(ca.Trusted))
		}
	}
}

func TestIssuingCANewTakesAName(t *testing.T) {
	r := &issuingCARun{t: t}
	out, _, code := r.run("", "new", "--secret", "second-issuing-ca")
	doc, _ := r.decode(out)
	if code != 0 || doc["metadata"].(map[string]any)["name"] != "second-issuing-ca" {
		t.Fatalf("%d %v", code, doc)
	}
	for _, bad := range []string{"Upper", "has space", "-lead", "", strings.Repeat("a", 254)} {
		if out, _, code := r.run("", "new", "--secret", bad); code == 0 || out != "" {
			t.Errorf("--secret %q: %d", bad, code)
		}
	}
	if out, _, code := r.run("", "new", "--json", "--secret", "x"); code != 2 || out != "" {
		t.Errorf("--json with --secret: %d %q", code, out)
	}
}

// Standard output that is a terminal is refused before anything is made or read, and the pipe is shown.
func TestIssuingCARefusesATerminalBeforeReadingOrMaking(t *testing.T) {
	r := &issuingCARun{t: t, terminal: true}
	for _, args := range [][]string{{"new"}, {"new", "--json"}, {"stage"}, {"switch"}, {"finish"}} {
		var out, errb bytes.Buffer
		stdoutIsTerminal = func(io.Writer) bool { return true }
		t.Cleanup(func() { stdoutIsTerminal = func(w io.Writer) bool { return false } })
		code := keyCmdWith(append([]string{"issuing-ca"}, args...), &out, &errb, keyEnv{in: failingReader{t}, stop: func() bool { return false }})
		if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "terminal") || !strings.Contains(errb.String(), "|") {
			t.Errorf("%v: %d %q %q", args, code, out.String(), errb.String())
		}
	}
	_ = r
}

type failingReader struct{ t *testing.T }

func (f failingReader) Read([]byte) (int, error) {
	f.t.Error("standard input was read before the terminal was refused")
	return 0, errors.New("read")
}

// Each refusal leaves standard output empty, says what to do, and holds no key.
func TestIssuingCARefusalsPrintNothingToStandardOutput(t *testing.T) {
	r := &issuingCARun{t: t}
	out, _, _ := r.run("", "new")
	_, set := r.decode(out)
	secretDoc := func(mutate func(meta map[string]any, data map[string]any, doc map[string]any)) string {
		doc, _ := r.decode(out)
		mutate(doc["metadata"].(map[string]any), doc["data"].(map[string]any), doc)
		b, _ := json.Marshal(doc)
		return string(b)
	}
	good := secretDoc(func(map[string]any, map[string]any, map[string]any) {})
	staged, _, code := r.run(good, "stage")
	if code != 0 {
		t.Fatal(code)
	}
	r.decode(staged)
	flat := func(s issuer.Set) string {
		m := map[string]string{}
		for n, v := range s {
			m[n] = string(v)
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	for _, c := range []struct {
		name, in, step, want string
	}{
		{"nothing came in", "", "stage", "nothing came in: look at the error of the command before the pipe"},
		{"only spaces", " \n", "switch", "nothing came in"},
		{"not JSON", "apiVersion: v1\n", "stage", "isn't JSON"},
		{"too big", strings.Repeat("x", 1<<20+1), "stage", "too big"},
		{"a flat value that is not text", `{"issuing-ca.pem": 5}`, "stage", "text"},
		{"switch with nothing staged", good, "switch", "nothing is staged"},
		{"finish with a staged CA and no previous", staged, "finish", "run switch first"},
		{"data that is not base64", secretDoc(func(_, d, _ map[string]any) { d["issuing-ca.key"] = "***" }), "stage", "base64"},
		{"a key pasted as text where base64 goes", secretDoc(func(_, d, _ map[string]any) { d["issuing-ca.key"] = string(set["issuing-ca.key"]) }), "stage", "base64"},
		{"stringData", secretDoc(func(_, _, doc map[string]any) { doc["stringData"] = map[string]any{"a": "b"} }), "stage", "stringData"},
		{"managed by External Secrets, by a label", secretDoc(func(m, _, _ map[string]any) {
			m["labels"] = map[string]any{"reconcile.external-secrets.io/managed": "true"}
		}), "stage", "External Secrets fills this Secret and would undo the change. Change it in your secrets manager"},
		{"managed by External Secrets, by an annotation", secretDoc(func(m, _, _ map[string]any) {
			m["annotations"] = map[string]any{"reconcile.external-secrets.io/data-hash": "abc"}
		}), "finish", "External Secrets fills this Secret"},
		{"finish on files that are no CA", `{"unrelated": "x"}`, "finish", "can't finish"},
		{"switch on files that are no CA", `{"unrelated": "x"}`, "switch", "can't switch"},
		{"a flat set that is not a CA", flat(issuer.Set{"issuing-ca.pem": []byte("junk"), "issuing-ca.key": set["issuing-ca.key"]}), "stage", "not usable"},
	} {
		r.remember(set)
		stdout, stderr, code := r.run(c.in, c.step)
		if code != 1 || stdout != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want %q", c.name, code, stdout, stderr, c.want)
		}
		r.quiet(c.name+": stderr", stderr)
		if strings.Contains(stderr, c.in) && len(c.in) > 40 {
			t.Errorf("%s: the refusal repeats the input", c.name)
		}
	}
}

// A damaged Secret that kubectl get passes along doesn't produce an output that replaces it: the tool printing
// nothing means kubectl replace gets an empty input, which it refuses.
func TestIssuingCAUnknownWordsAreRefusedWithoutEchoing(t *testing.T) {
	r := &issuingCARun{t: t}
	for _, args := range [][]string{nil, {"nope"}, {"new", "extra"}, {"stage", "extra"}} {
		out, errs, code := r.run("", args...)
		if code != 2 || out != "" {
			t.Errorf("%v: %d %q", args, code, out)
		}
		_ = errs
	}
}

// A step run again on what it made says so, changes nothing, prints the Secret as it was and exits 0, so that the restart after it in the chain
// is not skipped. The wrong order stays refused (above).
func TestAStepRunAgainSaysSoChangesNothingAndExitsZero(t *testing.T) {
	r := &issuingCARun{t: t}
	// a CA made an hour ago, so that the next one is newer by more than the second a certificate's start has
	old, err := issuer.NewSet(time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r.remember(old)
	body, err := newSecretJSON("port49-issuing-ca", old)
	if err != nil {
		t.Fatal(err)
	}
	out := string(body)
	for _, step := range []string{"stage", "switch", "finish"} {
		first, errs, code := r.run(out, step)
		if code != 0 {
			t.Fatalf("%s: %d %q", step, code, errs)
		}
		first2 := errs
		_, before := r.decode(first)
		again, errs, code := r.run(first, step)
		if code != 0 {
			t.Fatalf("%s again: exit %d, %q", step, code, errs)
		}
		_, after := r.decode(again)
		if len(after) != len(before) {
			t.Fatalf("%s again changed the files: %d then %d", step, len(before), len(after))
		}
		for n, v := range before {
			if string(after[n]) != string(v) {
				t.Errorf("%s again changed %s", step, n)
			}
		}
		for _, want := range []string{map[string]string{"stage": "already staged", "switch": "already switched", "finish": "nothing to finish"}[step],
			"Nothing was changed", "restart", "kubectl -n port49 get pods"} {
			if !strings.Contains(errs, want) {
				t.Errorf("%s again says no %q:\n%s", step, want, errs)
			}
		}
		if step == "stage" && (!strings.Contains(errs, "kubectl -n port49 patch secret port49-issuing-ca") || !strings.Contains(errs, "leaked too")) {
			t.Errorf("stage again does not say how to remove the staged files after a leak:\n%s", errs)
		}
		if step == "finish" && !strings.Contains(first2, "was not replaced: run stage") {
			t.Errorf("finish does not say what it did not replace:\n%s", first2)
		}
		r.quiet("stderr of "+step+" again", errs)
		out = first
	}
	// after finish, the note says that a broker trusts the old CA until it restarts
	_, errs, _ := r.run(out, "finish")
	if !strings.Contains(errs, "still trusts the old CA") {
		t.Errorf("finish again does not say that a broker trusts the old CA until it restarts:\n%s", errs)
	}
}
