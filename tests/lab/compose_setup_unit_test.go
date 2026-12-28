//go:build lab

package lab

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// The harness's compose stack is deploy/compose with the lab's files. Every file under /etc/port49/ that the stack's
// rendered port49d and broker configs name must be one that deploy/compose/setup.sh puts there, from a file that
// the harness lays out in local/ or config/. A file the product's stack stopped placing (the broker's client CA became
// client-ca.pem) then fails here, without a stack, and not as a broker that restarts for ever.

// setupPlacement is one line of setup.sh that puts a file in a component's volume.
var setupPlacement = regexp.MustCompile(`(?m)\b(?:pub|key|once|conf)\s+"\$([LC])/([^"\s*]+)"\s+/vol/(broker-etc|port49d-etc)/(\S+)`)

// setupPlaced is, for each component ("broker", "port49d"), the files it gets under /etc/port49/, by the path in the
// container, with the file of local/ or config/ each comes from. The directories setup.sh copies whole (keys,
// *.crl, directory/) are not here: placedFromDirectory handles them.
func setupPlaced(t *testing.T, script string) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{"broker": {}, "port49d": {}}
	for _, m := range setupPlacement.FindAllStringSubmatch(script, -1) {
		comp := map[string]string{"broker-etc": "broker", "port49d-etc": "port49d"}[m[3]]
		src := "local/" + m[2]
		if m[1] == "C" {
			src = "config/" + m[2]
		}
		out[comp]["/etc/port49/"+m[4]] = src
	}
	// devices() places the inventory beside each config.
	for _, comp := range []string{"broker", "port49d"} {
		out[comp]["/etc/port49/inventory.yaml"] = "config/inventory.yaml"
	}
	return out
}

// placedFromDirectory is the source of a file that setup.sh copies as a directory: every key to port49d's keys,
// every *.crl of local/broker and every file of local/directory to the broker.
func placedFromDirectory(comp, path string) (string, bool) {
	switch {
	case comp == "port49d" && strings.HasPrefix(path, "/etc/port49/keys/"):
		return "local/keys/" + strings.TrimPrefix(path, "/etc/port49/keys/"), true
	case comp == "broker" && strings.HasPrefix(path, "/etc/port49/broker/") && strings.HasSuffix(path, ".crl"):
		return "local/broker/" + filepath.Base(path), true
	case comp == "broker" && strings.HasPrefix(path, "/etc/port49/directory/") && strings.Count(path, "/") == 4:
		return "local/directory/" + filepath.Base(path), true
	}
	return "", false
}

var etcPath = regexp.MustCompile(`/etc/port49(?:-[a-z]+)?/[^\s"',}\]]*\.[a-z]+`)

// composeFilesUnderTest are the configs the lab's tests render: the stack as composeLabFiles gives it, and each
// test's own changes to it that run without a stack.
func composeFilesUnderTest(t *testing.T) map[string]func(map[string]string) error {
	t.Helper()
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "oxidized", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	block, names, err := exampleRole(string(example))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]func(map[string]string) error{
		"the stack":                func(map[string]string) error { return nil },
		"L49, phase A":             func(f map[string]string) error { return workloadE2EFiles(f, allRole, "oxidized_all") },
		"L49, phases B and C":      func(f map[string]string) error { return workloadE2EFiles(f, block, names...) },
		"the directory end to end": e2eFiles,
		"L56":                      l56Files,
		"OIDC end to end":          oidcE2EIssuingFiles,
		"L67":                      l67Files,
	}
}

func TestEveryFileTheComposeConfigsNameIsOneSetupPlaces(t *testing.T) {
	scriptRaw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	placed := setupPlaced(t, string(scriptRaw))
	if len(placed["broker"]) < 5 || len(placed["port49d"]) < 5 {
		t.Fatalf("setup.sh was read as placing %d and %d files: the pattern no longer fits it", len(placed["broker"]), len(placed["port49d"]))
	}
	overlays, err := filepath.Glob(filepath.Join("compose", "*.yaml"))
	if err != nil || len(overlays) == 0 {
		t.Fatalf("no compose overlays: %v", err)
	}
	var overlayText strings.Builder
	for _, o := range overlays {
		raw, _ := os.ReadFile(o)
		overlayText.Write(raw)
	}
	read := func(rel string) string {
		b, err := os.ReadFile(rel)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cases := composeFilesUnderTest(t)
	var names []string
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			std := read("port49d-lab.yaml")
			files, err := composeLabFiles(std, read(filepath.Join("slice", "broker.yaml")), read(filepath.Join("slice", "policy.yaml")),
				read("inventory-lab.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if err := cases[name](files); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			local, config, pki := filepath.Join(dir, "local"), filepath.Join(dir, "config"), filepath.Join(dir, "pki")
			for _, d := range []string{local, config, pki} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := layOutComposeFiles(local, config, pki, files, time.Now()); err != nil {
				t.Fatal(err)
			}
			for comp, cfg := range map[string]string{"port49d": "port49d.yaml", "broker": "port49-broker.yaml"} {
				for _, path := range etcPath.FindAllString(files[cfg], -1) {
					if !strings.HasPrefix(path, "/etc/port49/") {
						// an overlay's own volume, mounted at the path the config names
						if prefix := path[:strings.LastIndex(path, "/")]; !strings.Contains(overlayText.String(), ":"+prefix) {
							t.Errorf("%s names %s, and no overlay in tests/lab/compose mounts %s", cfg, path, prefix)
						}
						continue
					}
					src, ok := placed[comp][path]
					if !ok {
						src, ok = placedFromDirectory(comp, path)
					}
					if !ok {
						t.Errorf("%s names %s, and deploy/compose/setup.sh does not place that file for the %s", cfg, path, comp)
						continue
					}
					if _, err := os.Stat(filepath.Join(dir, src)); err != nil {
						t.Errorf("%s names %s, which setup.sh places from %s, and the harness does not lay that file out", cfg, path, src)
					}
				}
			}
		})
	}
}

// A refusal this test must be able to make: a config naming the file the stack no longer places is caught.
func TestComposeSetupCheckSeesAMissingFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	placed := setupPlaced(t, string(raw))
	if _, ok := placed["broker"]["/etc/port49/broker/client-ca.pem"]; !ok {
		t.Error("setup.sh no longer places the broker's client CA as client-ca.pem; the harness must follow")
	}
	if _, ok := placed["broker"]["/etc/port49/broker/broker-ca.pem"]; ok {
		t.Error("the check thinks setup.sh places broker-ca.pem")
	}
	if src, ok := placedFromDirectory("port49d", "/etc/port49/keys/lab_key_v1"); !ok || src != "local/keys/lab_key_v1" {
		t.Errorf("the device key's source: %q %v", src, ok)
	}
}

// A stack with a service that restarts or died stops the start at once; one-shot services that exited 0 do not.
func TestBrokenServiceSeesARestartingBroker(t *testing.T) {
	for _, c := range []struct{ states, want string }{
		{"setup=exited/0 etcd-init=exited/0 port49d=running/0 port49-broker=running/0", ""},
		{"setup=exited/0 port49d=running/0 port49-broker=restarting/1", "port49-broker"},
		{"setup=exited/1 port49d=created/0", "setup"},
		{"port49d=running/0 port49-broker=exited/2", "port49-broker"},
		{"", ""},
	} {
		if got := brokenService(c.states); got != c.want {
			t.Errorf("%q: %q, want %q", c.states, got, c.want)
		}
	}
}
