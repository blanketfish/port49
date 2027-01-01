// The compose files' static checks: they run with `go test ./...`, no Docker.
// A secret is a file, never an environment variable (spec decision 54 ruling
// 2): so no secret reference in the shipped config names the environment, and
// no `environment:` entry in compose.yaml looks like a secret. A failure names
// the file and the variable, never a value.
package compose

import (
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/docblocks"
	"github.com/blanketfish/port49/internal/edkey"
)

// secretName is an environment variable's name that says it holds a secret.
var secretName = regexp.MustCompile(`(?i)(SECRET|PASSWORD|PASSWD|PASSPHRASE|TOKEN|CREDENTIAL|PRIVATE|KEY)`)

// secretValue is a value that looks like key material: a long run of base64,
// base64url or hex characters (a path or a URL has a slash, a colon or a dot).
var secretValue = regexp.MustCompile(`^[A-Za-z0-9+_=-]{20,}$`)

// notSecret are names that match secretName and hold a public setting.
var notSecret = map[string]bool{"ETCD_INITIAL_CLUSTER_TOKEN": true}

// refsInEnv returns a complaint for each scalar in doc that is an env: secret
// reference, under any key.
func refsInEnv(file string, doc *yaml.Node) []string {
	var out []string
	var walk func(n *yaml.Node, path string)
	walk = func(n *yaml.Node, path string) {
		switch n.Kind {
		case yaml.DocumentNode, yaml.SequenceNode:
			for _, c := range n.Content {
				walk(c, path)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				walk(v, path+"."+k.Value)
			}
		case yaml.ScalarNode:
			if strings.HasPrefix(strings.TrimSpace(n.Value), "env:") {
				out = append(out, fmt.Sprintf("%s: %s names the environment (env:), and a secret is a file", file, strings.TrimPrefix(path, ".")))
			}
		}
	}
	walk(doc, "")
	return out
}

// envEntries returns a complaint for each environment entry of doc (a mapping or a list
// of NAME=value) whose name says secret or whose value looks like key material.
func envEntries(file string, doc *yaml.Node) []string {
	var out []string
	check := func(where, name, value string) {
		switch {
		case !notSecret[name] && secretName.MatchString(name):
			out = append(out, fmt.Sprintf("%s: %s sets %s, a name for a secret; a secret is a file", file, where, name))
		case secretValue.MatchString(value):
			out = append(out, fmt.Sprintf("%s: %s sets %s to a value that looks like key material; a secret is a file", file, where, name))
		}
	}
	var walk func(n *yaml.Node, path string)
	walk = func(n *yaml.Node, path string) {
		switch n.Kind {
		case yaml.DocumentNode:
			for _, c := range n.Content {
				walk(c, path)
			}
		case yaml.SequenceNode:
			for _, c := range n.Content {
				walk(c, path)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Value == "environment" {
					switch v.Kind {
					case yaml.MappingNode:
						for j := 0; j+1 < len(v.Content); j += 2 {
							check(path+".environment", v.Content[j].Value, v.Content[j+1].Value)
						}
					case yaml.SequenceNode:
						for _, e := range v.Content {
							name, value, _ := strings.Cut(e.Value, "=")
							check(path+".environment", name, value)
						}
					}
					continue
				}
				walk(v, path+"."+k.Value)
			}
		}
	}
	walk(doc, "")
	return out
}

func parse(t *testing.T, name string, body []byte) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return &doc
}

func TestNoSecretRefOrEnvironmentEntryIsAnEnvironmentSecret(t *testing.T) {
	dir := filepath.Join("..", "..", "deploy", "compose")
	cfgs, err := filepath.Glob(filepath.Join(dir, "config", "*.yaml"))
	if err != nil || len(cfgs) == 0 {
		t.Fatalf("no config files under %s: %v", dir, err)
	}
	for _, f := range cfgs {
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range refsInEnv(filepath.Base(f), parse(t, f, body)) {
			t.Error(c)
		}
	}
	for _, name := range []string{"compose.yaml", "compose.inventory.yaml"} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range envEntries(name, parse(t, name, body)) {
			t.Error(c)
		}
	}
}

// The checks catch what they are for: fake values only.
func TestTheStaticChecksCatchAnEnvironmentSecret(t *testing.T) {
	cfg := `
encryption:
  current: {id: c1, secret_ref: "env:FAKE_SEALING"}
keys:
  k:
    current: {version: 1, secret_ref: "file:/etc/port49/keys/tacacs_v1"}
stores:
  directory:
    etcd:
      password_secret_ref: "env:FAKE_ETCD"
`
	if got := refsInEnv("port49d.yaml", parse(t, "x", []byte(cfg))); len(got) != 2 {
		t.Fatalf("two env: refs expected, got %q", got)
	}
	clean := "encryption:\n  current: {id: c1, secret_ref: \"file:/etc/port49/secrets/encryption.key\"}\n"
	if got := refsInEnv("port49d.yaml", parse(t, "x", []byte(clean))); len(got) != 0 {
		t.Fatalf("a file ref was flagged: %q", got)
	}
	for name, doc := range map[string]string{
		"map name":   "services:\n  a:\n    environment:\n      PORT49_KEY_V1: x\n",
		"list name":  "services:\n  a:\n    environment:\n      - FAKE_PASSWORD=x\n",
		"map value":  "services:\n  a:\n    environment:\n      FAKE: ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n",
		"anchor use": "x-e: &e\n  environment:\n    SEALING_SECRET: x\nservices:\n  a: *e\n",
	} {
		if got := envEntries("compose.yaml", parse(t, name, []byte(doc))); len(got) == 0 {
			t.Errorf("%s: an environment secret was not caught", name)
		}
	}
	ok := "services:\n  a:\n    environment:\n      ETCD_INITIAL_CLUSTER_TOKEN: port49-compose\n      ETCD_DATA_DIR: /var/lib/etcd\n      U: https://etcd-1:2380\n"
	if got := envEntries("compose.yaml", parse(t, "ok", []byte(ok))); len(got) != 0 {
		t.Fatalf("ordinary settings were flagged: %q", got)
	}
}

// onceFunc is setup.sh's once(), extracted, so its cases run with no Docker.
func onceFunc(t *testing.T) string { return setupFunc(t, "once") }

// setupFunc is the function name of setup.sh.
func setupFunc(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/compose/setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, name+"() {")
	if i < 0 {
		t.Fatalf("setup.sh has no %s() function", name)
	}
	j := strings.Index(s[i:], "\n}\n")
	if j < 0 {
		t.Fatalf("setup.sh has no %s() function", name)
	}
	return s[i : i+j+3]
}

func runOnce(t *testing.T, src, dst string) (string, error) {
	t.Helper()
	script := "set -eu\nTMP=\n" + onceFunc(t) + `once "$1" "$2" "$(id -u)" "$(id -g)" 0400` + "\n"
	out, err := exec.Command("sh", "-c", script, "sh", src, dst).CombinedOutput()
	return string(out), err
}

// A sealing key that is in neither local/ nor the volume is skipped without a word: a rotation's
// last step leaves it so, and the daemon's own start check names a file the config still wants.
func TestOnceSkipsAKeyInNeitherPlace(t *testing.T) {
	d := t.TempDir()
	out, err := runOnce(t, filepath.Join(d, "gone"), filepath.Join(d, "installed"))
	if err != nil || out != "" {
		t.Fatalf("a key in neither place: err %v, output %q, want success and silence", err, out)
	}
	if _, err := os.Stat(filepath.Join(d, "installed")); err == nil {
		t.Fatal("once installed something from nothing")
	}
}

func TestOnceStillKeepsAnInstalledKeyWhoseSourceIsGone(t *testing.T) {
	d := t.TempDir()
	dst := filepath.Join(d, "installed")
	if err := os.WriteFile(dst, []byte("fake"), 0o400); err != nil {
		t.Fatal(err)
	}
	out, err := runOnce(t, filepath.Join(d, "gone"), dst)
	if err != nil || !strings.Contains(out, "is gone; keeping the installed") {
		t.Fatalf("err %v, output %q, want the keep line", err, out)
	}
}

// One name per file everywhere: the broker's sealing key is broker-encryption[-<id>].key in its volume,
// as on systemd, so `port49d key encryption --dir <port49d volume> --broker-dir <broker volume>` makes the
// compose pair, first key and rotation. The README carries that command and no shell recipe, and the old
// name is gone outright (pre-beta: no alias).
func TestTheComposeBrokerSealingKeyHasTheNameKeySealingWrites(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if y := read("../../deploy/compose/config/port49-broker.yaml"); !strings.Contains(y, "file:/etc/port49/secrets/broker-encryption.key}") {
		t.Error("port49-broker.yaml does not name /etc/port49/secrets/broker-encryption.key")
	}
	if y := read("../../deploy/compose/config/port49d.yaml"); !strings.Contains(y, "file:/etc/port49/secrets/encryption.key}") {
		t.Error("port49d.yaml does not name /etc/port49/secrets/encryption.key")
	}
	if s := read("../../deploy/compose/setup.sh"); !strings.Contains(s, "/vol/broker-etc/secrets/broker-encryption.key ") ||
		strings.Contains(s, "/vol/broker-etc/secrets/encryption.key") {
		t.Error("setup.sh does not place the broker's key as broker-encryption.key alone")
	}
	r := read("../../docs/site/operate/keys/encryption-key.md")
	for _, want := range []string{"key encryption --id e2", "--broker-dir"} {
		if !strings.Contains(r, want) {
			t.Errorf("the key rotation page does not show %q", want)
		}
	}
	for _, gone := range []string{"KEY_ID=", "/dev/urandom", "/b/secrets/encryption", "/b/secrets/$n"} {
		if strings.Contains(r, gone) {
			t.Errorf("the key rotation page still carries %q: the shell recipe or the old broker name", gone)
		}
	}
}

// A failed smoke prints the stack's logs to the CI log, which the public can read: through the secret
// filter, as the kind and systemd smokes do, never raw.
func TestTheSmokePrintsTheComposeLogsThroughTheSecretFilter(t *testing.T) {
	src, err := os.ReadFile("smoke_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`t\.Logf\("docker compose logs:\\n%s", ([^)]*)\)`).FindAllStringSubmatch(string(src), -1) {
		if !strings.Contains(m[1], "shapetest.Filtered(") {
			t.Errorf("smoke_test.go logs the compose output as %s, not through shapetest.Filtered", m[1])
		}
	}
	if !regexp.MustCompile(`docker compose logs`).Match(src) {
		t.Error("the smoke no longer prints the compose logs; update this check")
	}
}

// setup.sh makes the key that signs the inventory once, and replaces it only when it is told to, with the old public key beside
// the new one. A key that is gone after it was in use stops the stack: with a new one, port49d and the broker would refuse every
// inventory.
func TestSetupKeepsTheSigningKey(t *testing.T) {
	d := t.TempDir()
	at := func(name string) string { return filepath.Join(d, name) }
	for _, name := range []string{"bin", "etc", "state", "copy", "port49d", "broker"} {
		if err := os.Mkdir(at(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// port49d key inventory --dir DIR, with a new text at each call.
	fake := "#!/bin/sh\necho x >> " + at("calls") + "\nfor f in signing.key signing.pub; do " +
		"{ echo -----BEGIN; printf %044d $(wc -l < " + at("calls") + ") | base64; echo -----END; } > \"$4/$f\"; done\n"
	if err := os.WriteFile(at("bin/port49d"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	funcs := "pub() { cp \"$1\" \"$2\"; }\n"
	for _, name := range []string{"signing", "newkey", "pubkeys", "keyid", "serviceold", "keyids", "accepted", "nokey", "replacekey", "forgetkey"} {
		funcs += setupFunc(t, name)
	}
	run := func(script string) (string, error) {
		cmd := exec.Command("sh", "-c", "set -eu\nU=$(id -u)\n"+funcs+script)
		cmd.Dir, cmd.Env = d, append(os.Environ(), "PATH="+at("bin")+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	ok := func(script string) {
		t.Helper()
		if out, err := run(script); err != nil {
			t.Fatalf("%s: %v: %s", script, err, out)
		}
	}
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(at(name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	// keys checks which key the service signs with, and which two each reader accepts.
	keys := func(when, key, pub, old string) {
		t.Helper()
		if read("etc/signing/signing.key") != key {
			t.Errorf("%s: another signing key", when)
		}
		for _, v := range []string{"port49d", "broker"} {
			if read(v+"/inventory-signing.pub") != pub || read(v+"/inventory-signing-old.pub") != old {
				t.Errorf("%s: %s has other public keys", when, v)
			}
		}
	}
	const (
		up      = "signing etc/signing state copy port49d/inventory-signing.pub; serviceold etc state '' port49d broker; pubkeys etc/signing port49d broker"
		replace = "replacekey etc state port49d broker"
		forget  = "forgetkey etc state port49d broker"
	)
	if out, err := run(replace); err == nil || !strings.Contains(out, "there is no signing key to replace") {
		t.Fatalf("a replacement before the first start: %v: %s", err, out)
	}
	ok(up)
	first := read("etc/signing/signing.key")
	ok(up)
	keys("another up", first, first, first)

	ok(replace)
	second := read("etc/signing/signing.key")
	if second == first || read("etc/signing-old.pub") != first {
		t.Fatal("the replacement must make a new key and keep the old public one for the service")
	}
	ok(up)
	keys("after the replacement", second, second, first)
	if out, err := run(replace); err == nil || !strings.Contains(out, "run forget-old-signing-key first") {
		t.Fatalf("a second replacement too early: %v: %s", err, out)
	}
	ok(forget)
	ok(up)
	keys("after the old key is forgotten", second, second, second)

	// Anything that shows that a key was in use keeps setup from making another one.
	if err := os.RemoveAll(at("etc/signing")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at("copy/bundle"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sign := range []string{"port49d/inventory-signing.pub", "copy", "state port49d/none copy"} {
		if out, err := run("signing etc/signing " + sign); err == nil || !strings.Contains(out, "Restore the key from your backup, or make a new one") {
			t.Errorf("a lost key with %s: %v: %s", sign, err, out)
		}
	}
	if _, err := os.Stat(at("etc/signing")); err == nil {
		t.Error("setup made a key in place of a lost one")
	}
	// A start that ended before anything was published leaves at most the socket.
	if err := os.WriteFile(at("state/control.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ok("signing etc/signing state port49d/none")
	if err := os.RemoveAll(at("etc/signing")); err != nil {
		t.Fatal(err)
	}
	ok(replace)
	keys("a lost key is replaced", read("etc/signing/signing.key"), read("etc/signing/signing.pub"), second)
}

// hostFile is a file or directory of the host that a command of the docs writes: the target of a redirect, of install from
// stdin, or of a directory that a container gets writable.
// A placeholder is <word> standing alone (after a space, a quote or the line's start, and before a space, a quote or the line's
// end) or inside a path or an image's name (after a letter, a digit, a slash or a colon, as in local/<name>.tar). Anything else stays a redirect:
// sort <in>out.txt, sort <in>./out.txt and cat <<EOF>./key write files.
var (
	placeholderAlone  = regexp.MustCompile(`(^|[\s"'])<[A-Za-z][\w-]*>([\s"']|$)`)
	placeholderInPath = regexp.MustCompile(`([\w/:])<[A-Za-z][\w-]*>`)
)

// unplaceholder replaces each placeholder with X. It runs the standalone rule twice, since one match takes the space that a
// next placeholder needs before it (<a> <b>).
func unplaceholder(s string) string {
	for range 2 {
		s = placeholderAlone.ReplaceAllString(s, "${1}X${2}")
	}
	return placeholderInPath.ReplaceAllString(s, "${1}X")
}

var hostFile = regexp.MustCompile(`(?:(?:^|[^0-9&<>])>>?\s*|install .*/dev/stdin |mkdir -p |-v "?\$PWD/|compose cp [\w.-]+:\S+ )([\w./-]+)`)

// hostFiles are the files that the shell commands in text write, relative to deploy/compose.
func hostFiles(text string) []string {
	var out []string
	for _, b := range docblocks.Lang(text, "sh") {
		// what runs in setup's container writes there
		// a placeholder such as <device> is not a redirect
		body := unplaceholder(b.Body)
		for _, line := range strings.Split(regexp.MustCompile(`setup -c '[^']*'`).ReplaceAllString(body, ""), "\n") {
			for _, m := range hostFile.FindAllStringSubmatch(line, -1) {
				if m[1] != "/dev/null" && m[1] != "-" {
					out = append(out, m[1])
				}
			}
		}
	}
	return out
}

// No secret of the stack can get into a commit or an image. setup writes to volumes only, and every file that the docs let an
// operator write beside compose.yaml is in local/ or is .env, which git and the image build both ignore.
func TestNothingTheStackWritesReachesGitOrTheImage(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, name := range []string{"compose.yaml", "compose.inventory.yaml"} {
		var f struct {
			Services map[string]struct{ Volumes []string }
		}
		if err := yaml.Unmarshal([]byte(read("../../deploy/compose/"+name)), &f); err != nil {
			t.Fatal(err)
		}
		for svc, s := range f.Services {
			for _, v := range s.Volumes {
				if strings.ContainsAny(v[:1], "./$~") && !strings.HasSuffix(v, ":ro") {
					t.Errorf("%s: %s can write to the host: %s", name, svc, v)
				}
			}
		}
	}

	ignored := func(path string) bool {
		clean := filepath.Clean(path)
		return (clean == ".env" || strings.HasPrefix(clean+"/", "local/")) &&
			exec.Command("git", "-C", "../../deploy/compose", "check-ignore", "-q", "--no-index", clean+"/x").Run() == nil
	}
	docker := "\n" + read("../../.dockerignore")
	for _, rule := range []string{"deploy/compose/local/", "**/*.env"} {
		if !strings.Contains(docker, "\n"+rule+"\n") {
			t.Errorf(".dockerignore lacks %s", rule)
		}
	}

	var tabs string // the container tabs of First sync and of the page about its keys
	for _, tab := range strings.Split(read("../../docs/site/install/devices/netbox-nautobot.md")+read("../../docs/site/operate/devices/start-a-sync.md")+read("../../docs/site/install/devices/move-from-a-file.md")+read("../../docs/site/troubleshoot/inventory-key.md"), `=== "`)[1:] {
		if strings.HasPrefix(tab, "Containers") {
			tabs += tab
		}
	}
	for page, text := range map[string]string{"first-sync.md and inventory-key.md": tabs, "deploy/compose/README.md": read("../../deploy/compose/README.md")} {
		files := hostFiles(text)
		if len(files) < 2 {
			t.Errorf("%s: found only %q; the check no longer reads its commands", page, files)
		}
		for _, f := range files {
			if f == "deploy/compose/config/inventory.yaml" {
				continue // the trial's pretend switch, no secret, and its last step puts the file back
			}
			if !ignored(f) {
				t.Errorf("%s writes %s, which git or the image build would pick up: use local/", page, f)
			}
		}
	}
	if got := hostFiles("```sh\n(umask 077; x - > port49-signing.tar)\na 2>&1 >/dev/null\n" +
		"docker compose cp s:/etc/signing port49-signing\n```"); len(got) != 2 || ignored(got[0]) || ignored(got[1]) {
		t.Errorf("the check must catch a key beside compose.yaml: %q", got)
	}
	if got := hostFiles("```sh\nport49 ssh <device> -- show version\nport49 ssh '<a>' <b> -- show clock\n```"); len(got) != 0 {
		t.Errorf("a placeholder is not a redirect: %q", got)
	}
	for _, glued := range []string{"sort <in>out.txt", "cat <<EOF>signing.key", "sort <in>./out.txt", "sort <in>/tmp/out.txt", "cat <<EOF>./signing.key"} {
		if got := hostFiles("```sh\n" + glued + "\n```"); len(got) != 1 {
			t.Errorf("%s writes a file, found %q", glued, got)
		}
	}
	if got := hostFiles("```sh\ncat key > local/<name>.tar\n```"); len(got) != 1 || !ignored(got[0]) {
		t.Errorf("a placeholder inside local/ stays a local/ file: %q", got)
	}
	if !ignored("local/port49-signing.tar") || !ignored(".env") {
		t.Error("local/ and .env must be ignored")
	}
}

// Whatever happens while the signing key is replaced, the service keeps the key that signed its saved inventory, and the output
// says which keys port49d and the broker accept. The keys are real ones.
func TestTheServiceKeepsTheKeyOfItsSavedInventory(t *testing.T) {
	bin := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", bin+"/", "../../cmd/port49d").CombinedOutput(); err != nil {
		t.Fatalf("building port49d: %v: %s", err, out)
	}
	funcs := "set -eu\nU=$(id -u)\npub() { cp \"$1\" \"$2\"; }\n"
	for _, name := range []string{"newkey", "pubkeys", "keyid", "serviceold", "keyids", "accepted", "nokey", "replacekey", "forgetkey"} {
		funcs += setupFunc(t, name)
	}
	const (
		first   = "newkey etc/signing; serviceold etc state '' port49d broker; pubkeys etc/signing port49d broker; cp etc/signing/signing.pub first"
		up      = "; serviceold etc state '' port49d broker; pubkeys etc/signing port49d broker"
		replace = "; replacekey etc state port49d broker"
		forget  = "; forgetkey etc state port49d broker"
		second  = replace + "; cp etc/signing/signing.pub second"
		// new-signing-key is interrupted after it has made the key
		interrupted = "; pubkeys() { exit 0; }; (replacekey etc state port49d broker); cp etc/signing/signing.pub second"
		// a service that wasn't stopped signs with the second key while the third is made
		late = "; cp second.json state/published.json"
	)
	for name, c := range map[string]struct {
		then   string // the commands after the first key is in use
		says   string
		stops  bool
		old    string   // the key that the service keeps
		accept []string // the keys that port49d and the broker accept; "now" is the one that the service signs with
	}{
		"the new key":                      {then: second, says: "accept: only OLD before, and NOW (new) and OLD (old) after the SIGHUP", old: "first", accept: []string{"now", "first"}},
		"the old key is forgotten":         {then: second + forget, says: "only NOW after the SIGHUP", old: "first", accept: []string{"now", "now"}},
		"a third key before a signature":   {then: second + forget + replace, old: "first", accept: []string{"now", "second"}},
		"a third key after a signature":    {then: second + late + forget + replace, old: "second", accept: []string{"now", "second"}},
		"the second key signs too late":    {then: second + forget + replace + forget + late + up, old: "second", accept: []string{"now", "now"}},
		"the second key is lost":           {then: second + forget + "; rm -r etc/signing" + replace, old: "first", accept: []string{"now", "second"}},
		"interrupted, then up":             {then: interrupted + up, old: "first", accept: []string{"now", "first"}},
		"interrupted, then forgotten":      {then: interrupted + forget, says: "only NOW after the SIGHUP", old: "first", accept: []string{"now", "now"}},
		"the keys' volume is lost":         {then: second + "; rm -r etc/*" + forget + replace, old: "first", accept: []string{"now", "second"}},
		"only the history is left":         {then: second + forget + "; mkdir state/history; cp second.json state/history/9.json; mv state/published.json state/history/10.json" + replace, old: "first", accept: []string{"now", "second"}},
		"a key that is not here":           {then: second + forget + "; cp other.json state/published.json" + replace, says: "and that key isn't here", old: "first", accept: []string{"now", "second"}},
		"the first key from a backup":      {then: second + forget + "; rm etc/signing-old.pub" + up + "; cp first etc/old-backup.pub" + up, old: "first", accept: []string{"now", "now"}},
		"a damaged inventory":              {then: "; echo '{\"document\":' > state/published.json" + replace, says: "Nothing was changed", stops: true, old: "first", accept: []string{"first", "first"}},
		"damaged, the old key to go":       {then: second + "; echo > state/published.json" + forget, says: "Nothing was changed", stops: true, old: "first", accept: []string{"now", "first"}},
		"damaged, and up":                  {then: "; echo > state/published.json" + up, old: "first", accept: []string{"first", "first"}},
		"nothing saved":                    {then: "; rm state/published.json" + second, old: "first", accept: []string{"now", "first"}},
		"everything but the state is gone": {then: "; rm -r etc/* port49d/* broker/*" + replace, says: "start afresh", stops: true},
	} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			at := func(name string) string { return filepath.Join(d, name) }
			for _, dir := range []string{"etc", "state", "port49d", "broker"} {
				if err := os.Mkdir(at(dir), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			run := func(script string) (string, error) {
				cmd := exec.Command("sh", "-c", funcs+script)
				cmd.Dir, cmd.Env = d, append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			id := func(name string) string {
				t.Helper()
				raw, err := os.ReadFile(at(name))
				if err != nil {
					t.Fatal(err)
				}
				block, _ := pem.Decode(raw)
				if block == nil {
					t.Fatalf("%s isn't PEM", name)
				}
				return edkey.Ed25519KeyID(block.Bytes[12:])
			}
			save := func(name, id string) {
				t.Helper()
				if err := os.WriteFile(at(name), []byte(`{"document":"e30=","key_id":"`+id+`","signature":"AA=="}`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if out, err := run(first); err != nil {
				t.Fatalf("the first key: %v: %s", err, out)
			}
			save("state/published.json", id("first"))
			save("other.json", "ed25519:0123456789abcdef")
			then, secondOut := c.then, ""
			var err error
			if i := strings.Index(then, "cp etc/signing/signing.pub second"); i >= 0 {
				i += len("cp etc/signing/signing.pub second")
				if secondOut, err = run(strings.TrimPrefix(then[:i], ";")); err != nil {
					t.Fatalf("the second key: %v: %s", err, secondOut)
				}
				save("second.json", id("second"))
				then = then[i:]
			}
			out := ""
			if then = strings.TrimPrefix(then, ";"); then != "" {
				out, err = run(then)
			} else {
				out = secondOut
			}
			if (err != nil) != c.stops {
				t.Fatalf("%v, want it to stop: %v: %s", err, c.stops, out)
			}
			if c.old == "" {
				if !strings.Contains(out, c.says) {
					t.Fatalf("it doesn't say %q: %s", c.says, out)
				}
				return
			}
			now := "etc/signing/signing.pub"
			if says := strings.NewReplacer("NOW", id(now), "OLD", id("first")).Replace(c.says); !strings.Contains(out, says) {
				t.Errorf("it doesn't say %q: %s", says, out)
			}
			if id("etc/signing-old.pub") != id(c.old) {
				t.Errorf("the service must keep the %s key", c.old)
			}
			for _, v := range []string{"port49d", "broker"} {
				for i, file := range []string{"/inventory-signing.pub", "/inventory-signing-old.pub"} {
					want := c.accept[i]
					if want == "now" {
						want = now
					}
					if id(v+file) != id(want) {
						t.Errorf("%s%s is another key than %s", v, file, c.accept[i])
					}
				}
			}
		})
	}
}

// setup.sh copies the broker's optional public CA files into its volume when they are in local/broker: the CA of scripts' certificates
// and the bundle that the broker sends clients. The docs name both at /etc/port49/broker, so a file that setup leaves in local/ is
// one the broker never sees.
func TestSetupCopiesTheBrokersOptionalCAs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"client-ca.pem", "idp-ca.pem", "workload-ca.pem", "ca-bundle.pem"} {
		want := `pub "$L/broker/` + name + `" /vol/broker-etc/broker/` + name
		if !strings.Contains(string(raw), want) {
			t.Errorf("setup.sh does not copy %s into the broker's volume: want a line with %s", name, want)
		}
	}
}
