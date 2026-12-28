//go:build lab

package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// The harness's compose stack is deploy/compose with the lab's files. Every file the stack's rendered port49d config,
// broker config and policy name must reach the container that reads it: through a volume that compose.yaml, or an
// overlay of tests/lab/compose for that service, mounts at the folder of the file, holding a file of that name; and
// the file must come from one that the harness lays out. A file the product's stack stopped placing (the broker's
// client CA became client-ca.pem) then fails here, without a stack, and not as a broker that restarts for ever.
//
// It reads setup.sh, compose.yaml and the overlays as text. What it does not check: the contents of a file, the
// owner and mode setup.sh gives it, a setup.sh line that is conditional (it only needs its source when a test
// supplies it), and an overlay's mount that is not a named volume filled by `install ... /vol/NAME` in the same file.
// If setup.sh, compose.yaml or an overlay changes its way of writing any of these, the patterns below stop matching
// and the test says so instead of passing.

// placementLine is one line of setup.sh that puts a file in a component's volume. The line is unconditional when it
// begins with the command; behind `||` it is conditional.

var placementLine = regexp.MustCompile(`(?m)^(?:.*?\|\|\s*)?(?:(?P<cmd>pub|key|once|conf)\s+"\$(?P<dir>[LC])/(?P<src>[^"\s*]+)"\s+/vol/(?P<vol>[a-z0-9-]+)/(?P<dest>\S+))`)

// placement is where setup.sh puts one file: in the volume, at the path, from local/ or config/.
type placement struct {
	src           string // "local/etcd/ca.pem"
	unconditional bool   // the line is at the start of a line, not behind `||`
}

// dirCopy is a folder of the volume that setup.sh fills from every file of a folder of local/ that ends in suffix.
type dirCopy struct{ vol, dest, src, suffix string }

// setupFacts is what setup.sh does, read from its text.
type setupFacts struct {
	placed  map[string]map[string]placement // volume -> path in the volume -> source
	copies  []dirCopy
	sources []string // the sources of every unconditional line, with the etcd member loop expanded
}

func readSetup(t *testing.T, script string) setupFacts {
	t.Helper()
	f := setupFacts{placed: map[string]map[string]placement{}}
	add := func(vol, dest string, p placement) {
		if f.placed[vol] == nil {
			f.placed[vol] = map[string]placement{}
		}
		f.placed[vol][dest] = p
	}
	body := script
	if i := strings.Index(body, `if [ "${PORT49_INVENTORY:-}" = service ]; then`); i >= 0 {
		if j := strings.Index(body[i:], "\nfi\n"); j >= 0 {
			body = body[:i] + body[i+j+4:] // the inventory service's own files: no test of the lab sets it
		}
	}
	for _, line := range strings.Split(body, "\n") {
		m := placementLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		g := func(n string) string { return m[placementLine.SubexpIndex(n)] }
		src := "local/" + g("src")
		if g("dir") == "C" {
			src = "config/" + g("src")
		}
		unconditional := strings.HasPrefix(line, g("cmd")+" ")
		add(g("vol"), g("dest"), placement{src, unconditional})
		if unconditional {
			f.sources = append(f.sources, src)
		}
	}
	// devices() puts the inventory beside each config.
	for _, m := range regexp.MustCompile(`(?m)^devices\s+/vol/([a-z0-9-]+)/(\S+)`).FindAllStringSubmatch(body, -1) {
		add(m[1], m[2], placement{"config/inventory.yaml", true})
		f.sources = append(f.sources, "config/inventory.yaml")
	}
	// the three etcd members and the root of etcd, written by a loop and by `install`
	for _, m := range regexp.MustCompile(`(?m)^\s*(?:pub|key|install[^\n"]*)\s+"\$L/etcd/(\$m[^"]*|[^"$]+)"`).FindAllStringSubmatch(body, -1) {
		if strings.HasPrefix(m[1], "$m") {
			for _, n := range []string{"etcd-1", "etcd-2", "etcd-3"} {
				f.sources = append(f.sources, "local/etcd/"+strings.Replace(m[1], "$m", n, 1))
			}
		} else {
			f.sources = append(f.sources, "local/etcd/"+m[1])
		}
	}
	// whole folders: the device keys, the revocation lists, the directory's files
	if m := regexp.MustCompile(`for k in "\$L"/(\w+)/\*; do[\s\S]*?once "\$k" "/vol/([a-z0-9-]+)/\$\(basename "\$k"\)"`).FindStringSubmatch(body); m != nil {
		f.copies = append(f.copies, dirCopy{vol: m[2], dest: "", src: "local/" + m[1], suffix: ""})
	}
	if m := regexp.MustCompile(`(?m)^crls "\$L/(\w+)" /vol/([a-z0-9-]+)/(\w+)`).FindStringSubmatch(body); m != nil {
		f.copies = append(f.copies, dirCopy{vol: m[2], dest: m[3], src: "local/" + m[1], suffix: ".crl"})
	}
	if m := regexp.MustCompile(`(?m)^directory "\$L/(\w+)" /vol/([a-z0-9-]+)/(\w+)`).FindStringSubmatch(body); m != nil {
		f.copies = append(f.copies, dirCopy{vol: m[2], dest: m[3], src: "local/" + m[1], suffix: ""})
	}
	return f
}

// fromFolder is the source of a file that setup.sh copies with its folder: "" when no folder copy covers it.
func (f setupFacts) fromFolder(vol, rel string) string {
	dir, name := filepath.Split(rel)
	dir = strings.TrimSuffix(dir, "/")
	for _, c := range f.copies {
		if c.vol == vol && c.dest == dir && name != "" && strings.HasSuffix(name, c.suffix) {
			return c.src + "/" + name
		}
	}
	return ""
}

// mount is a named volume at a path of a service.
type mount struct{ vol, path string }

// serviceBlock is the text of one service of a compose file: from its line to the next service's.
func serviceBlock(text, name string) string {
	var out []string
	in := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "  "+name+":") && !strings.HasPrefix(line, "   ") {
			in = true
			continue
		}
		if in && len(line) > 2 && line[0] == ' ' && line[1] == ' ' && line[2] != ' ' && line[2] != '#' {
			break
		}
		if in && len(line) > 0 && line[0] != ' ' && line[0] != '#' {
			break
		}
		if in {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

var namedMount = regexp.MustCompile(`(?m)^\s+-\s+([a-z][a-z0-9-]*):(/[^\s:]*)(?::\w+)?\s*$`)

func mountsOf(block string) []mount {
	var out []mount
	for _, m := range namedMount.FindAllStringSubmatch(block, -1) {
		out = append(out, mount{m[1], strings.TrimSuffix(m[2], "/")})
	}
	return out
}

// overlayFiles is, for one overlay file, the files of each named volume that a one-shot service installs into it:
// the service mounts the volume at /vol and runs `install ... /vol/NAME`.
func overlayFiles(text string) map[string][]string {
	out := map[string][]string{}
	var services []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(strings.TrimSpace(line), ":") &&
			!strings.HasPrefix(strings.TrimSpace(line), "#") {
			services = append(services, strings.TrimSuffix(strings.TrimSpace(line), ":"))
		}
	}
	for _, svc := range services {
		block := serviceBlock(text, svc)
		for _, m := range mountsOf(block) {
			if m.path != "/vol" {
				continue
			}
			for _, f := range regexp.MustCompile(`/vol/([A-Za-z0-9._-]+)`).FindAllStringSubmatch(block, -1) {
				out[m.vol] = append(out[m.vol], f[1])
			}
		}
	}
	return out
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

// reach says where the file at a path of a component's container comes from, or why it does not arrive. The
// component's mounts are those of its service in compose.yaml and in every overlay.
type stackText struct {
	setup    setupFacts
	compose  string
	overlays map[string]string // file name -> text
}

var serviceOf = map[string]string{"port49d": "port49d", "broker": "port49-broker"}
var etcVolumeOf = map[string]string{"port49d": "port49d-etc", "broker": "broker-etc"}

func (s stackText) reach(comp, path string) (src string, problem string) {
	svc := serviceOf[comp]
	mounts := mountsOf(serviceBlock(s.compose, svc))
	files := map[string][]string{} // a volume an overlay fills -> its files
	for _, text := range s.overlays {
		mounts = append(mounts, mountsOf(serviceBlock(text, svc))...)
		for v, fs := range overlayFiles(text) {
			files[v] = append(files[v], fs...)
		}
	}
	best := mount{}
	for _, m := range mounts {
		if (path == m.path || strings.HasPrefix(path, m.path+"/")) && len(m.path) > len(best.path) {
			best = m
		}
	}
	if best.vol == "" {
		return "", fmt.Sprintf("no volume is mounted at its folder in the %s service", svc)
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(path, best.path), "/")
	if fs, ok := files[best.vol]; ok {
		if !slices.Contains(fs, rel) {
			return "", fmt.Sprintf("the overlay volume %s, mounted there, holds %v, and not %s", best.vol, fs, rel)
		}
		return "", "" // laid out by the overlay's own service, from files the test writes
	}
	if p, ok := s.setup.placed[best.vol][rel]; ok {
		return p.src, ""
	}
	if src := s.setup.fromFolder(best.vol, rel); src != "" {
		return src, ""
	}
	return "", fmt.Sprintf("deploy/compose/setup.sh does not place %s in the volume %s that is mounted there", rel, best.vol)
}

func TestEveryFileTheComposeConfigsNameIsOneSetupPlaces(t *testing.T) {
	scriptRaw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	composeRaw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	setup := readSetup(t, string(scriptRaw))
	if len(setup.placed["broker-etc"]) < 5 || len(setup.placed["port49d-etc"]) < 5 || len(setup.copies) != 3 {
		t.Fatalf("setup.sh was read as placing %d and %d files and %d folders: the patterns no longer fit it",
			len(setup.placed["broker-etc"]), len(setup.placed["port49d-etc"]), len(setup.copies))
	}
	// setup writes each component's volume where compose.yaml mounts it for setup, and the component reads it where
	// compose.yaml mounts it for the component
	for vol, at := range map[string]string{"port49d-etc": "/vol/port49d-etc", "broker-etc": "/vol/broker-etc", "port49d-keys": "/vol/port49d-keys"} {
		if !slices.Contains(mountsOf(serviceBlock(string(composeRaw), "setup")), mount{vol, at}) {
			t.Errorf("compose.yaml does not mount %s at %s in the setup service", vol, at)
		}
	}
	overlays, err := filepath.Glob(filepath.Join("compose", "*.yaml"))
	if err != nil || len(overlays) == 0 {
		t.Fatalf("no compose overlays: %v", err)
	}
	stack := stackText{setup: setup, compose: string(composeRaw), overlays: map[string]string{}}
	for _, o := range overlays {
		raw, err := os.ReadFile(o)
		if err != nil {
			t.Fatal(err)
		}
		stack.overlays[o] = string(raw)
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
			laid := func(src string) bool {
				_, err := os.Stat(filepath.Join(dir, src))
				return err == nil
			}
			// every file setup.sh installs without a condition has to be there, or `up` stops in setup
			for _, src := range setup.sources {
				if !laid(src) {
					t.Errorf("deploy/compose/setup.sh installs %s at every start, and the harness does not lay that file out", src)
				}
			}
			for _, c := range []struct{ comp, file string }{
				{"port49d", "port49d.yaml"}, {"broker", "port49-broker.yaml"}, {"port49d", "policy.yaml"},
			} {
				for _, path := range etcPath.FindAllString(files[c.file], -1) {
					src, problem := stack.reach(c.comp, path)
					switch {
					case problem != "":
						t.Errorf("%s names %s, and %s", c.file, path, problem)
					case src != "" && !laid(src):
						t.Errorf("%s names %s, which setup.sh places from %s, and the harness does not lay that file out", c.file, path, src)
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
	setup := readSetup(t, string(raw))
	if _, ok := setup.placed["broker-etc"]["broker/client-ca.pem"]; !ok {
		t.Error("setup.sh no longer places the broker's client CA as client-ca.pem; the harness must follow")
	}
	if _, ok := setup.placed["broker-etc"]["broker/broker-ca.pem"]; ok {
		t.Error("the check thinks setup.sh places broker-ca.pem")
	}
	if src := setup.fromFolder("port49d-keys", "lab_key_v1"); src != "local/keys/lab_key_v1" {
		t.Errorf("the device key's source: %q", src)
	}
	if src := setup.fromFolder("broker-etc", "broker/x.crl"); src != "local/broker/x.crl" {
		t.Errorf("a revocation list's source: %q", src)
	}
}

// What the check must see in a stack that has drifted: each case changes one thing of the real files, as a change
// to the product's stack would, and the check has to name it.
func TestComposeSetupCheckSeesDrift(t *testing.T) {
	setupRaw, _ := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "setup.sh"))
	composeRaw, _ := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", "compose.yaml"))
	overlayRaw, _ := os.ReadFile(filepath.Join("compose", "oxidized.yaml"))
	overlay := string(overlayRaw)
	stack := func(setup, compose, over string) stackText {
		return stackText{setup: readSetup(t, setup), compose: compose, overlays: map[string]string{"oxidized": over}}
	}
	real := stack(string(setupRaw), string(composeRaw), overlay)
	if src, problem := real.reach("port49d", "/etc/port49/keys/lab_key_v1"); problem != "" || src != "local/keys/lab_key_v1" {
		t.Fatalf("the real stack: %q %q", src, problem)
	}
	if src, problem := real.reach("broker", "/etc/port49-workload/workload-ca.pem"); problem != "" || src != "" {
		t.Fatalf("the real stack's workload CA: %q %q", src, problem)
	}
	for _, c := range []struct {
		name, comp, path        string
		setup, compose, overlay [2]string // old, new
	}{
		{name: "the device keys go to another folder of the volume", comp: "port49d", path: "/etc/port49/keys/lab_key_v1",
			setup: [2]string{`"/vol/port49d-keys/$(basename "$k")"`, `"/vol/port49d-keys/v2/$(basename "$k")"`}},
		{name: "the device keys are installed from another folder", comp: "port49d", path: "/etc/port49/keys/lab_key_v1",
			setup: [2]string{`for k in "$L"/keys/*; do`, `for k in "$L"/devicekeys/*; do`}},
		{name: "setup puts the broker's client CA under another name", comp: "broker", path: "/etc/port49/broker/client-ca.pem",
			setup: [2]string{`/vol/broker-etc/broker/client-ca.pem`, `/vol/broker-etc/broker/clients.pem`}},
		{name: "the overlay writes the workload CA under another name", comp: "broker", path: "/etc/port49-workload/workload-ca.pem",
			overlay: [2]string{`/vol/workload-ca.pem`, `/vol/workload-ca-2.pem`}},
		{name: "the overlay mounts the volume into port49d, not the broker", comp: "broker", path: "/etc/port49-workload/workload-ca.pem",
			overlay: [2]string{"  port49-broker:\n    volumes:\n      - workload-pki:/etc/port49-workload:ro", "  port49d:\n    volumes:\n      - workload-pki:/etc/port49-workload:ro"}},
		{name: "compose.yaml mounts broker-etc somewhere else", comp: "broker", path: "/etc/port49/port49-broker.yaml",
			compose: [2]string{"broker-etc:/etc/port49:ro", "broker-etc:/etc/port49-broker:ro"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			sub := func(text string, r [2]string) string {
				if r[0] == "" {
					return text
				}
				if !strings.Contains(text, r[0]) {
					t.Fatalf("the real file no longer has %q: update this case", r[0])
				}
				return strings.Replace(text, r[0], r[1], 1)
			}
			s := stack(sub(string(setupRaw), c.setup), sub(string(composeRaw), c.compose), sub(overlay, c.overlay))
			// seen: the path does not arrive, or it comes from another file than it did, which the harness does not lay out
			wantSrc, _ := real.reach(c.comp, c.path)
			if src, problem := s.reach(c.comp, c.path); problem == "" && src == wantSrc {
				t.Errorf("%s: the check sees nothing wrong", c.name)
			}
		})
	}
	// a line that setup.sh runs at every start, with a source the harness does not have, is among the sources
	extra := readSetup(t, string(setupRaw)+"\npub \"$L/etcd/new.pem\" /vol/broker-etc/etcd/new.pem\n")
	if !slices.Contains(extra.sources, "local/etcd/new.pem") {
		t.Error("a new unconditional line of setup.sh is not among the sources the harness must lay out")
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
