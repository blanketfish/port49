package sdtest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/tests/kind/kindtest"
	"github.com/blanketfish/port49/tests/shapes/shapetest"
	"gopkg.in/yaml.v3"
)

func shipped(t *testing.T, rel ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{kindtest.Root(), "deploy", "systemd"}, rel...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func withoutComments(s string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

func TestMemberRewritesEachExampleToItsOwnPorts(t *testing.T) {
	seen := map[string]bool{}
	for n := 1; n <= 3; n++ {
		out, err := Member(shipped(t, "examples", "etcd-"+string(rune('0'+n))+".yaml"), n)
		if err != nil {
			t.Fatal(err)
		}
		if live := withoutComments(out); strings.Contains(live, "example.com") || strings.Contains(live, "0.0.0.0") {
			t.Errorf("member %d keeps a name it cannot use in one container:\n%s", n, out)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		c, p := ClientPort(n), PeerPort(n)
		if doc["listen-client-urls"] != "https://127.0.0.1:"+itoa(c) || doc["listen-peer-urls"] != "https://127.0.0.1:"+itoa(p) {
			t.Errorf("member %d listens on %v / %v, want %d / %d", n, doc["listen-client-urls"], doc["listen-peer-urls"], c, p)
		}
		if doc["advertise-client-urls"] != "https://localhost:"+itoa(c) {
			t.Errorf("member %d advertises %v", n, doc["advertise-client-urls"])
		}
		ic, _ := doc["initial-cluster"].(string)
		for m := 1; m <= 3; m++ {
			if !strings.Contains(ic, "etcd-"+itoa(m)+"=https://localhost:"+itoa(PeerPort(m))) {
				t.Errorf("member %d's initial-cluster lacks member %d's peer port: %s", n, m, ic)
			}
		}
		if seen[itoa(c)] {
			t.Errorf("client port %d is used twice", c)
		}
		seen[itoa(c)] = true
	}
	if ClientPort(1) != 2379 || PeerPort(1) != 2380 || ClientPort(2) != 2479 || PeerPort(2) != 2480 || ClientPort(3) != 2579 || PeerPort(3) != 2580 {
		t.Error("the ports are not the brief's 2379/2380, 2479/2480, 2579/2580")
	}
	if _, err := Member("name: etcd-1\n", 1); err == nil {
		t.Error("a member file with nothing to rewrite was accepted")
	}
}

func TestEndpointsNamesEveryMemberByItsPort(t *testing.T) {
	for _, f := range []string{"port49d.yaml", "port49-broker.yaml"} {
		out, err := Endpoints(shipped(t, "config", f))
		if err != nil {
			t.Fatal(err)
		}
		for n := 1; n <= 3; n++ {
			if !strings.Contains(out, "https://localhost:"+itoa(ClientPort(n))) {
				t.Errorf("%s lacks member %d's URL", f, n)
			}
		}
		if strings.Contains(withoutComments(out), "example.com") {
			t.Errorf("%s keeps example.com", f)
		}
	}
	if _, err := Endpoints("stores: {}\n"); err == nil {
		t.Error("a config with no endpoints was accepted")
	}
}

// The inventory cell points both configs at the service in the container.
func TestTheShippedConfigsNameTheInventoryServiceTheCellMoves(t *testing.T) {
	for _, f := range []string{"port49d.yaml", "port49-broker.yaml"} {
		body, err := shapetest.UseInventoryService(shipped(t, "config", f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if out, err := shapetest.Replace(body, InventoryURL, "https://localhost:"); err != nil || !strings.Contains(out, "https://localhost:8445") {
			t.Errorf("%s: the service's address isn't localhost:8445 after the change (%v)", f, err)
		}
	}
}

func TestPolicyIsKeyedKAndAdmitsTheSubnet(t *testing.T) {
	out, err := Policy(shipped(t, "config", "policy.yaml"), "172.31.49.0/24")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		KeyGroups []struct {
			Match  struct{ CIDR string } `yaml:"match"`
			KeyRef string                `yaml:"key_ref"`
		} `yaml:"key_groups"`
		Keys map[string]struct {
			Current struct {
				SecretRef string `yaml:"secret_ref"`
			} `yaml:"current"`
		} `yaml:"keys"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.KeyGroups) != 1 || doc.KeyGroups[0].Match.CIDR != "172.31.49.0/24" || doc.KeyGroups[0].KeyRef != "k" {
		t.Errorf("key_groups: %+v", doc.KeyGroups)
	}
	if doc.Keys["k"].Current.SecretRef != "file:/etc/port49/keys/tacacs_v1" {
		t.Errorf("keys.k: %+v", doc.Keys)
	}
}

func TestNoKeysDropsTheKeysBlockOnly(t *testing.T) {
	p, _ := Policy(shipped(t, "config", "policy.yaml"), "172.31.49.0/24")
	out, err := NoKeys(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["keys"]; ok {
		t.Error("keys: is still there")
	}
	if _, ok := doc["key_groups"]; !ok {
		t.Error("key_groups was dropped with it: the refusal would be a different one")
	}
	if _, err := NoKeys("scopes: []\n"); err == nil {
		t.Error("a policy with no keys: was accepted")
	}
}

func TestBrokerForATrialAndMetricsOnTheBridge(t *testing.T) {
	b, err := Broker(shipped(t, "config", "port49-broker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b, "certificate_status: {disabled: true}") || !strings.Contains(b, `metrics_listen: ":9050"`) || strings.Contains(b, "use_aia") {
		t.Errorf("broker config:\n%s", b)
	}
	d, err := Daemon(shipped(t, "config", "port49d.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d, `metrics_listen: ":9049"`) {
		t.Errorf("port49d config:\n%s", d)
	}
	if _, err := Daemon("metrics_listen: \"127.0.0.1:9049\"\n"); err == nil {
		t.Error("a daemon config that already has a metrics_listen was accepted")
	}
}

func TestParseShow(t *testing.T) {
	m := ParseShow("NRestarts=3\nActiveState=activating\nExecMainStartTimestamp=Wed 2026-10-28 10:00:00 UTC\nEmpty=\n")
	if m["NRestarts"] != "3" || m["ActiveState"] != "activating" || m["ExecMainStartTimestamp"] != "Wed 2026-10-28 10:00:00 UTC" {
		t.Errorf("%v", m)
	}
	if v, ok := m["Empty"]; !ok || v != "" {
		t.Errorf("an empty value: %q %v", v, ok)
	}
}

func TestRefusalNamesTheDirectory(t *testing.T) {
	line := "port49d: config: /etc is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it"
	if !Refusal(line, "/etc") {
		t.Error("the fence's line is not recognised")
	}
	if Refusal(line, "/var/spool") || Refusal("port49d: /etc is mode drwxr-xr-x; fine", "/etc") {
		t.Error("a line about another directory, or one that is not a refusal, was recognised")
	}
}

// Plan 7's 3am ruling: a unit waiting on a down store or a bad policy recovers by itself, so neither
// unit may ever reach `failed` from restarts (the smoke asserts the behaviour, this the setting).
func TestBothUnitsHaveNoStartLimit(t *testing.T) {
	for _, u := range []string{"port49d.service", "port49-broker.service"} {
		if !regexp.MustCompile(`(?m)^StartLimitIntervalSec=0$`).MatchString(shipped(t, u)) {
			t.Errorf("%s does not set StartLimitIntervalSec=0", u)
		}
	}
}

// The smoke does not make /var/lib/etcd; the shipped tmpfiles file does, 0700 etcd:etcd.
func TestTmpfilesMakesEtcdsDataDirectory(t *testing.T) {
	live := withoutComments(shipped(t, "examples", "tmpfiles-etcd.conf"))
	if !regexp.MustCompile(`(?m)^d /var/lib/etcd 0700 etcd etcd -$`).MatchString(live) {
		t.Errorf("tmpfiles-etcd.conf does not make /var/lib/etcd 0700 etcd:etcd:\n%s", live)
	}
	if !strings.Contains(shipped(t, "README.md"), "systemd-tmpfiles --create port49-etcd.conf") {
		t.Error("the README does not make etcd's folders with tmpfiles-etcd.conf")
	}
}

func TestRunArgsGrantsOnlySysAdminAndNoDevice(t *testing.T) {
	args := RunArgs("c", "n", "img:dev")
	line := strings.Join(args, " ")
	if f := Forbidden(line); len(f) != 0 {
		t.Fatalf("the docker run line grants %v: %s", f, line)
	}
	var caps []string
	for i, a := range args {
		if a == "--cap-add" {
			caps = append(caps, args[i+1])
		}
		for _, bad := range []string{"-v", "--volume", "--mount", "--device", "--privileged", "--pid=host", "--net=host", "--network=host"} {
			if a == bad {
				t.Errorf("the docker run line has %s", bad)
			}
		}
	}
	if strings.Join(caps, ",") != "SYS_ADMIN" {
		t.Errorf("capabilities added: %v, want exactly SYS_ADMIN", caps)
	}
	for _, want := range []string{"--cgroupns=private", "--tmpfs /run", "--tmpfs /run/lock", "--tmpfs /tmp", "--security-opt apparmor=unconfined"} {
		if !strings.Contains(line, want) {
			t.Errorf("the docker run line lacks %q: %s", want, line)
		}
	}
	for i, a := range args {
		if a == "-p" && !strings.HasPrefix(args[i+1], "127.0.0.1:") {
			t.Errorf("port %s is published beyond 127.0.0.1", args[i+1])
		}
	}
	if args[len(args)-1] != "img:dev" || args[0] != "run" {
		t.Errorf("the line does not run the image: %v", args)
	}
}

func TestForbiddenFindsEveryWayToHandOverTheHostsDevices(t *testing.T) {
	for text, want := range map[string]string{
		"docker run --privileged x":                                            "--privileged",
		"docker run --device /dev/tpm0 x":                                      "--device",
		"docker run --device=/dev/bus/usb x":                                   "--device",
		"docker run -v /dev:/dev x":                                            "a bind mount of /dev",
		"docker run --volume /dev/bus/usb:/dev/bus/usb x":                      "a bind mount of /dev",
		"docker run --volume=/dev:/dev x":                                      "a bind mount of /dev",
		"docker run --mount type=bind,source=/dev,target=/dev x":               "a bind mount of /dev",
		"docker run --mount type=bind,src=/dev/hidraw0,target=/x x":            "a bind mount of /dev",
		"docker run --cap-add ALL x":                                           "--cap-add ALL",
		"docker run --cap-add=all x":                                           "--cap-add all",
		`"run", "-d", "--privileged", "--cgroupns=private"`:                    "--privileged",
		"docker run --cap-add SYS_ADMIN --privileged --tmpfs /run image":       "--privileged",
		"docker run --cap-add SYS_PTRACE x":                                    "--cap-add SYS_PTRACE",
		"docker run --device-cgroup-rule='c 10:* rmw' x":                       "--device-cgroup-rule",
		"docker run --security-opt seccomp=unconfined x":                       "seccomp=unconfined",
		"docker run --pid=host x":                                              "the host's pid namespace",
		"docker run --pid host x":                                              "the host's pid namespace",
		"docker run --userns=host x":                                           "the host's user namespace",
		"docker run --network=host x":                                          "the host's network namespace",
		"docker run --net host x":                                              "the host's network namespace",
		"docker run --ipc=host x":                                              "the host's ipc namespace",
		"docker run --uts host x":                                              "the host's uts namespace",
		"docker run -v /sys/fs/cgroup:/sys/fs/cgroup:rw x":                     "a bind mount of /sys",
		"docker run -v /sys/fs/cgroup:/sys/fs/cgroup:ro x":                     "a bind mount of /sys",
		"docker run -v /sys/fs/cgroup/../..:/x x":                              "a bind mount of /sys",
		"docker run --mount type=bind,src=/sys/fs/cgroup/../../,target=/h x":   "a bind mount of /sys",
		"docker run -v /sys/fs/cgroup/../..:/h x":                              "a bind mount of /sys",
		"docker run -v /var/run/docker.sock:/s x":                              "a host bind mount of /var/run/docker.sock",
		"docker run -v /proc:/p x":                                             "a host bind mount of /proc",
		"docker run -v /var/devices:/x x":                                      "a host bind mount of /var/devices",
		"docker run -v/x:/x y":                                                 "a host bind mount of /x",
		"docker run -v/dev:/x y":                                               "a bind mount of /dev",
		`"-v", "/home/ryan:/x"`:                                                "a host bind mount of /home/ryan",
		`"-v","/home/ryan:/x"`:                                                 "a host bind mount of /home/ryan",
		`"-v/home/ryan:/x"`:                                                    "a host bind mount of /home/ryan",
		"docker run --volume /proc:/p x":                                       "a host bind mount of /proc",
		"docker run --volume=/etc:/p x":                                        "a host bind mount of /etc",
		"docker run --mount type=bind,source=/var/run/docker.sock,target=/s x": "a host bind mount of /var/run/docker.sock",
		"docker run --mount type=bind,src=/etc/../proc,target=/s x":            "a host bind mount of /proc",
		"docker run -v/sys:/x y":                                               "a bind mount of /sys",
		`"-v/sys:/x"`:                                                          "a bind mount of /sys",
		`"--volume", "/proc:/p"`:                                               "a host bind mount of /proc",
		`"-v", "/var/run/docker.sock:/var/run/docker.sock"`:                    "a host bind mount of /var/run/docker.sock",
		`"--volume=/opt/data:/d"`:                                              "a host bind mount of /opt/data",
		`"--mount", "type=bind,source=/proc,target=/p"`:                        "a host bind mount of /proc",
		"docker run -v /var/../sys:/s x":                                       "a bind mount of /sys",
		"docker run --volume=/sys/fs/cgroup/../../../dev:/d x":                 "a bind mount of /dev",
		"docker run --mount type=bind,src=/sys/fs/cgroup,target=/x x":          "a bind mount of /sys",
		"docker run --mount type=bind,source=/sys/fs/cgroup,dst=/x x":          "a bind mount of /sys",
		"docker run --mount type=bind,src=/home/../sys,target=/x x":            "a bind mount of /sys",
		`"-v", "/sys/fs/cgroup:/sys/fs/cgroup"`:                                "a bind mount of /sys",
		"docker run -v /sys/kernel:/k x":                                       "a bind mount of /sys",
		"docker run --mount type=bind,src=/sys,target=/s x":                    "a bind mount of /sys",
		"docker run -v /sys:/sys x":                                            "a bind mount of /sys",
		"docker run -v /:/host x":                                              "a bind mount of /",
		"docker run --mount type=bind,source=/,target=/h x":                    "a bind mount of /",
	} {
		got := Forbidden(text)
		if len(got) == 0 || got[0] != want {
			t.Errorf("%q: found %v, want %s", text, got, want)
		}
	}
	for _, ok := range []string{
		"docker run --cgroupns=private --cap-add SYS_ADMIN --security-opt apparmor=unconfined --tmpfs /run image",
		"docker run -v port49data:/x image",
		"docker run -v port49data:/x -v logs:/y image",
		"docker run --mount type=volume,src=port49data,dst=/x image",
		"docker run --mount type=tmpfs,dst=/run image",
		`"-v", "port49data:/x"`,
		"docker run --tmpfs /dev/shm image", // a tmpfs is not a host device
		`"--cap-add", "SYS_ADMIN"`,
	} {
		if got := Forbidden(ok); len(got) != 0 {
			t.Errorf("%q was refused for %v", ok, got)
		}
	}
}

// Nothing the smoke runs hands the container a host device, whichever file starts it: the Go harness,
// the image, the two Makefile recipes and the workflow. The Go harness runs the container only through
// RunArgs.
func TestTheHarnessNeverGrantsTheHostsDevices(t *testing.T) {
	root := kindtest.Root()
	read := func(rel ...string) string {
		b, err := os.ReadFile(filepath.Join(append([]string{root}, rel...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	files := map[string]string{
		"tests/systemd/Dockerfile":      read("tests", "systemd", "Dockerfile"),
		".github/workflows/systemd.yml": read(".github", "workflows", "systemd.yml"),
	}
	// Every Go file in the smoke's package, whatever it is named: a new file that runs docker is scanned.
	goFiles, err := filepath.Glob(filepath.Join(root, "tests", "systemd", "*.go"))
	if err != nil || len(goFiles) < 3 {
		t.Fatalf("found %d Go files in tests/systemd (%v), want smoke_test.go, cells_test.go and l84_test.go at least", len(goFiles), err)
	}
	for _, f := range goFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		files["tests/systemd/"+filepath.Base(f)] = string(b)
	}
	mk := read("Makefile")
	for _, target := range []string{"systemd-smoke", "lab-l84-systemd"} {
		files["Makefile "+target] = recipe(t, mk, target)
	}
	for name, text := range files {
		if f := Forbidden(text); len(f) != 0 {
			t.Errorf("%s grants %v", name, f)
		}
	}
	smoke := files["tests/systemd/smoke_test.go"]
	if !strings.Contains(smoke, "sdtest.RunArgs(container, network, image)") || strings.Contains(smoke, `"run", "-d"`) {
		t.Error("the smoke does not start its container through sdtest.RunArgs alone")
	}
	if !strings.Contains(smoke, `breakGlass := must(sdtest.BreakGlass(readHost(t, filepath.Join(u.root, "docs", "site", "operate", "people", "revoke.md"))))`) ||
		!strings.Contains(smoke, "line := breakGlass\n") || !strings.Contains(smoke, "\t\tb.sh(line)\n") || strings.Contains(smoke, "runuser") {
		t.Error("the smoke does not run the page's break-glass line as written")
	}
	if !strings.Contains(read("tests", "systemd", "Dockerfile"), "dbus ca-certificates sudo") {
		t.Error("the image has no sudo, which the README's break-glass line needs")
	}
	if !strings.Contains(read("tests", "systemd", "Dockerfile"), "mount -o remount,rw /sys/fs/cgroup") {
		t.Error("the image's init does not make its own cgroup mount writable: a container without full privilege has it read-only")
	}
}

// recipe is a Makefile target's text, from its name to the next blank line.
func recipe(t *testing.T, mk, target string) string {
	t.Helper()
	i := strings.Index(mk, "\n"+target+":")
	if i < 0 {
		t.Fatalf("the Makefile has no %s target", target)
	}
	rest := mk[i+1:]
	if j := strings.Index(rest, "\n\n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// A killed run (the workflow cancelled, make interrupted) must not leave the container or its network:
// both targets remove them after go test whatever its result and keep its exit status, and the workflow
// does the same in a step that always runs.
func TestAKilledRunLeavesNoContainerOrNetwork(t *testing.T) {
	mk := func() string {
		b, err := os.ReadFile(filepath.Join(kindtest.Root(), "Makefile"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}()
	for _, target := range []string{"systemd-smoke", "lab-l84-systemd"} {
		r := recipe(t, mk, target)
		goTest := strings.Index(r, "go test -tags systemd")
		rm := strings.Index(r, "docker rm -f port49systemd")
		net := strings.Index(r, "docker network rm port49systemd")
		if goTest < 0 || rm < goTest || net < goTest {
			t.Errorf("%s does not remove the container and network after go test:\n%s", target, r)
		}
		if !strings.Contains(r, "|| rc=$$?") || !strings.Contains(r, "exit $$rc") {
			t.Errorf("%s loses go test's exit status:\n%s", target, r)
		}
	}
	wf, err := os.ReadFile(filepath.Join(kindtest.Root(), ".github", "workflows", "systemd.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Jobs map[string]struct {
			Steps []struct {
				If  string `yaml:"if"`
				Run string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(wf, &doc); err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"smoke", "smoke-arm64"} {
		found := false
		for _, s := range doc.Jobs[job].Steps {
			if s.If == "always()" && strings.Contains(s.Run, "docker rm -f port49systemd") && strings.Contains(s.Run, "docker network rm port49systemd") {
				found = true
			}
		}
		if !found {
			t.Errorf("the workflow's %s job has no always() step that removes the container and the network", job)
		}
	}
}

func TestParseStatAndWant(t *testing.T) {
	st, err := ParseStat("port49-broker:port49-broker 700 /var/backups/port49-broker\nroot:root 600 /var/backups/port49/etcd-2026-10-28.db\n")
	if err != nil || len(st) != 2 {
		t.Fatalf("%v %v", st, err)
	}
	if err := st[0].Want("port49-broker:port49-broker", "700"); err != nil {
		t.Error(err)
	}
	if st[1].Want("root:root", "644") == nil || st[1].Want("etcd:etcd", "600") == nil {
		t.Error("a wrong mode or owner passed")
	}
	for _, bad := range []string{"root 600 /x", "root:root rw /x", "root:root 600", ""} {
		if _, err := ParseStat(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestParseSecurityReadsTheUnitRows(t *testing.T) {
	out := "UNIT                  EXPOSURE PREDICATE HAPPY\nport49d.service            2.0 OK        \U0001F642\nport49-broker.service      1.8 OK        \U0001F642\n"
	m, err := ParseSecurity(out)
	if err != nil || m["port49d.service"] != 2.0 || m["port49-broker.service"] != 1.8 {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"", "no table here\n", "port49d.service  UNSAFE OK\n"} {
		if _, err := ParseSecurity(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// The smoke runs the README's break-glass line as written, so the README must hold exactly one.
func TestTheRevokingPageHoldsOneBreakGlassLine(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(kindtest.Root(), "docs", "site", "operate", "people", "revoke.md"))
	if err != nil {
		t.Fatal(err)
	}
	line, err := BreakGlass(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if line != "sudo -u port49-broker port49-broker revoke --offline --principal user:bob@example.com" {
		t.Errorf("the page's break-glass line is %q: the smoke revokes bob", line)
	}
	if _, err := BreakGlass("nothing here"); err == nil {
		t.Error("a page with no break-glass line was accepted")
	}
	if _, err := BreakGlass(line + "\n" + line + "\n"); err == nil {
		t.Error("two break-glass lines were accepted")
	}
}

func TestReReadFindsEveryReloadLine(t *testing.T) {
	j := "broker: SIGHUP: per_login_mfa hardware_key_touch verifies attestations against /etc/port49/broker/attestation-roots.pem; re-read: 1 roots (was 1)\n" +
		"other\nbroker: SIGHUP: x; re-read: 2 roots (was 1)\n"
	got := ReRead(j)
	if len(got) != 2 || got[0] != [2]int{1, 1} || got[1] != [2]int{2, 1} {
		t.Errorf("%v", got)
	}
	if len(ReRead("broker: SIGHUP: keeping the attestation roots already in force")) != 0 {
		t.Error("a refused reload was read as a re-read")
	}
}

// The smoke does not make the directories it puts files in: tmpfiles.d does, and the README says so.
func TestTmpfilesMakesTheConfigDirectories(t *testing.T) {
	port49 := withoutComments(shipped(t, "tmpfiles.d", "port49.conf"))
	for _, want := range []string{`^d /etc/port49/etcd 0711 root root -$`, `^d /etc/port49/broker 0711 root root -$`} {
		if !regexp.MustCompile(`(?m)` + want).MatchString(port49) {
			t.Errorf("tmpfiles.d/port49.conf lacks %s", want)
		}
	}
	etcd := withoutComments(shipped(t, "examples", "tmpfiles-etcd.conf"))
	for _, want := range []string{`^d /etc/etcd 0755 root root -$`, `^d /etc/etcd/pki 0755 root root -$`} {
		if !regexp.MustCompile(`(?m)` + want).MatchString(etcd) {
			t.Errorf("tmpfiles-etcd.conf lacks %s", want)
		}
	}
	smoke, err := os.ReadFile(filepath.Join(kindtest.Root(), "tests", "systemd", "smoke_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(smoke), "install -d") {
		t.Error("the smoke makes a directory itself (install -d): the shipped tmpfiles.d should")
	}
}

// The smokes whose containers or nodes could reach host root refuse to start on a host with a TPM or a
// Yubico key: the Makefile runs the check first, and each harness runs it before it starts anything.
func TestSmokesRefuseOnAKeyHost(t *testing.T) {
	root := kindtest.Root()
	read := func(rel ...string) string {
		b, err := os.ReadFile(filepath.Join(append([]string{root}, rel...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	mk := read("Makefile")
	for _, target := range []string{"systemd-smoke", "kind-smoke", "kind-smoke-red", "lab-l84-systemd", "lab-l82", "lab-l83", "lab-l85"} {
		first := strings.Fields(strings.SplitN(strings.TrimPrefix(strings.SplitN(mk[strings.Index(mk, "\n"+target+":")+1:], "\n", 2)[0], target+":"), "##", 2)[0])
		if len(first) == 0 || first[0] != "smoke-keyhost" {
			t.Errorf("%s does not run smoke-keyhost before anything else (prerequisites %v)", target, first)
		}
	}
	if r := recipe(t, mk, "smoke-keyhost"); !strings.Contains(r, "go run ./tests/shapes/cmd/keyhost") {
		t.Errorf("smoke-keyhost does not run the guard:\n%s", r)
	}
	for _, c := range []struct{ file, after string }{
		{"tests/systemd/smoke_test.go", "func newBox(t *testing.T) box {\n\tt.Helper()\n\tshapetest.RefuseOnKeyHost(t)"},
		{"tests/kind/smoke_test.go", "func TestKindSmoke(t *testing.T) {\n\tshapetest.RefuseOnKeyHost(t)"},
		{"tests/kind/stack.go", "func BringUpWith(t *testing.T, name string, o Options) *Stack {\n\tt.Helper()\n\tshapetest.RefuseOnKeyHost(t)"},
		{"tests/kind/kindtest/kindtest.go", "\tt.Helper()\n\tshapetest.RefuseOnKeyHost(t)\n\tkind := Bin("},
	} {
		if !strings.Contains(read(strings.Split(c.file, "/")...), c.after) {
			t.Errorf("%s does not refuse on a key host before it starts anything", c.file)
		}
	}
	if !strings.Contains(read("Makefile"), "NOT an\n# isolation boundary") && !strings.Contains(mk, "isolation boundary") {
		t.Error("the Makefile comment does not say the container is not an isolation boundary")
	}
	for _, r := range [][]string{{"deploy", "systemd", "README.md"}, {"deploy", "helm", "port49", "README.md"}} {
		if txt := read(r...); !strings.Contains(txt, "run in CI") || !strings.Contains(txt, "refuse to start on a host with a TPM or a security key") {
			t.Errorf("%s does not say the smokes run in CI and refuse locally on a host with a TPM or security key", filepath.Join(r...))
		}
	}
	if strings.Contains(mk, "the host's TPM\n# and security key stay out of it") {
		t.Error("the Makefile still claims the flags keep the host's TPM and key out")
	}
}

// The key-host override is for GitHub-hosted runners only. In .github/ (workflows in .yml and .yaml, and
// any action.yml or action.yaml), the variable's name may occur anywhere only as the job-level env key of
// a job whose runs-on is a GitHub-hosted ubuntu label, with the value "1": a run line, a $GITHUB_ENV
// write, a step env or a workflow-level env is refused, and so is any other occurrence in the file text.
// The systemd smoke job must set it. Neither the Makefile (outside a comment) nor any Go file but the
// guard's own files names it. A self-hosted runner that carries an ubuntu-* label cannot be told from a
// hosted one statically; that case is a review matter, and agents never set the override locally.
func TestTheKeyHostEscapeIsOnlyOnHostedRunners(t *testing.T) {
	root := kindtest.Root()
	var files []string
	err := filepath.WalkDir(filepath.Join(root, ".github"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow files found under .github: %v", err)
	}
	hosted := regexp.MustCompile(`^ubuntu-(latest|[0-9]+\.[0-9]+(-arm)?)$`)
	set := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var w struct {
			Jobs map[string]struct {
				RunsOn any            `yaml:"runs-on"`
				Env    map[string]any `yaml:"env"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(b, &w); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		allowed := 0
		for name, j := range w.Jobs {
			v, ok := j.Env[kindKeyHost]
			if !ok {
				continue
			}
			if ro, _ := j.RunsOn.(string); !hosted.MatchString(ro) || v != "1" {
				t.Errorf("%s job %s sets the override (%v) with runs-on %v: only GitHub-hosted ubuntu-* runners may, and only to \"1\"", f, name, v, j.RunsOn)
				continue
			}
			allowed++
		}
		if n := strings.Count(string(b), kindKeyHost); n != allowed {
			t.Errorf("%s names the override %d times but %d hosted job envs set it: it may appear only as a hosted job's env key, never in a run line, a $GITHUB_ENV write, a step or workflow env, or a comment", f, n, allowed)
		}
		set += allowed
	}
	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "systemd.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var sm struct {
		Jobs map[string]struct {
			Env map[string]any `yaml:"env"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &sm); err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"smoke", "smoke-arm64"} {
		if sm.Jobs[job].Env[kindKeyHost] != "1" {
			t.Errorf("the systemd %s job does not set the override, so it would refuse on a hosted runner with a vTPM", job)
		}
	}
	if set == 0 {
		t.Error("no workflow job sets the override")
	}
	mk, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range strings.Split(string(mk), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") && strings.Contains(l, kindKeyHost) {
			t.Errorf("Makefile:%d names the override outside a comment: %s", i+1, l)
		}
	}
	// Go files: only the guard and its own test may name it, test files included. This file builds the
	// name from two pieces so that it need not be exempt.
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == ".worktrees" || d.Name() == "node_modules" || d.Name() == "logs") {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "shapetest/keyhost.go") || strings.HasSuffix(p, "shapetest/keyhost_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), kindKeyHost) || strings.Contains(string(b), "KeyHost"+"Override") {
			t.Errorf("%s names the key-host override: only the guard and its test may", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

var kindKeyHost = "PORT49_SMOKE_ON_" + "KEY_HOST"

// The tests/systemd package holds the smoke and L84's cell test, which needs its own environment and
// fails INVALID without it. Each target runs its one test by an anchored name.
func TestEachSystemdTargetRunsOneAnchoredTest(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(kindtest.Root(), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	mk := string(b)
	for target, name := range map[string]string{"systemd-smoke": "TestSystemdSmoke", "lab-l84-systemd": "TestL84Credentials"} {
		r := recipe(t, mk, target)
		if want := "-run '^" + name + "$$'"; !strings.Contains(r, want) {
			t.Errorf("%s does not run %s: want %s in\n%s", target, name, want, r)
		}
	}
}

// put writes through a temp file beside its target, so the target's directory must exist: the
// image has no /etc/sysusers.d. The script makes it, 0755, before the mktemp.
func TestPutScriptCreatesTheParentDirectory(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "sysusers.d", "deep", "etcd.conf")
	cmd := exec.Command("sh", "-c", PutScript, "sh", target, u.Uid, "0640")
	cmd.Stdin = strings.NewReader("u etcd - -\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the script failed with no parent directory: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "u etcd - -\n" {
		t.Errorf("the file holds %q, %v", b, err)
	}
	for p, want := range map[string]os.FileMode{target: 0o640, filepath.Dir(target): 0o755} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s is %v, %v, want %v", filepath.Base(p), fi, err, want)
		}
	}
	if ents, _ := os.ReadDir(filepath.Dir(target)); len(ents) != 1 {
		t.Errorf("the directory holds %d entries, want only the file (no temp left behind)", len(ents))
	}
}

// The package makes /etc/port49/etcd 0711, and the smoke has to run with that.
func TestPutScriptKeepsTheModeOfADirectory(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "etcd")
	if err := os.Mkdir(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", PutScript, "sh", filepath.Join(dir, "ca.pem"), u.Uid, "0644")
	cmd.Stdin = strings.NewReader("x\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o711 {
		t.Errorf("the directory is %v, %v, want 0711", fi, err)
	}
}

// The wording the smoke looks for is the fence's own, taken from the fence on a real tree: a
// group-writable ancestor of the file read ("the directory D (above F) is mode drwxrwxr-x, writable
// by others than its owner ... - chmod go-w it, or ..."). A regexp of the smoke's own guess is how the
// two drift, so this test runs the fence.
func TestRefusalMatchesTheFencesWordingForAnAncestor(t *testing.T) {
	top := t.TempDir()
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	mid := filepath.Join(top, "etc")
	p := filepath.Join(mid, "port49", "port49d.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x: 1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mid, 0o775); err != nil {
		t.Fatal(err)
	}
	_, err := fence.Read(p, 1<<20, "config file")
	if err == nil {
		t.Fatal("the fence accepted a group-writable ancestor")
	}
	line := "port49d: " + err.Error()
	if !Refusal(line, mid) {
		t.Errorf("Refusal does not match the fence's line for an ancestor: %q", line)
	}
	if Refusal(line, filepath.Join(top, "other")) || Refusal(line, "/etc") {
		t.Errorf("Refusal matched a directory the line does not name: %q", line)
	}
	if Refusal("the directory "+mid+" (above x) is mode drwxr-xr-x, fine", mid) {
		t.Error("Refusal matched a line that does not say writable by others")
	}
	// the old plain form still matches
	if !Refusal("the directory "+mid+" is mode drwxrwxr-x, writable by others than its owner", mid) {
		t.Error("Refusal no longer matches the plain form")
	}
}

func TestRefusalSummaryIsAClosedAlphabet(t *testing.T) {
	j := strings.Join([]string{
		"port49d: the directory /etc (above /etc/port49/port49d.yaml) is mode drwxrwxr-x, writable by others than its owner; whoever can write it decides who gets access - chmod go-w it, or, if others share it, move the file",
		"unrelated line mentioning a token eyJhbGciOiJIUzI1NiJ9abcdefghijklmnop",
		"port49d: /etc/port49/keys/core_v1 is mode -rw-rw-rw-: a secret file may be group-readable, never world-readable",
		"x is mode (secret-9f8e7d6c5b4a39281706f5e4d3c2b1a0) y",
	}, "\n")
	got := RefusalSummary(j)
	want := "the directory /etc (above /etc/port49/port49d.yaml) | drwxrwxr-x | chmod\n/etc/port49/keys/core_v1 | -rw-rw-rw- | none"
	if got != want {
		t.Errorf("RefusalSummary =\n%q\nwant\n%q", got, want)
	}
	if RefusalSummary("nothing here") != "no line holds \"is mode\"" {
		t.Error("the empty summary is not said")
	}
}

// ExecReload is `kill -HUP $MAINPID`: the reload cell waits for the broker to be active with a main
// process and ready before it reloads, and a failed reload names the unit's state, not only the exit.
func TestTheReloadCellWaitsForTheBrokerAndNamesItsState(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(kindtest.Root(), "tests", "systemd", "cells_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i := strings.Index(src, "func reloadCell(")
	if i < 0 {
		t.Fatal("no reloadCell")
	}
	body := src[i:]
	wait := strings.Index(body, `"the broker to be active with a main process"`)
	reload := strings.Index(body, `"systemctl", "reload", "port49-broker"`)
	if wait < 0 || reload < 0 || wait > reload {
		t.Errorf("reloadCell reloads (at %d) before it waits for the broker to be active (at %d)", reload, wait)
	}
	for _, want := range []string{`s["MainPID"] != "0"`, `shapetest.Ready(t, "127.0.0.1:9050")`, `"ActiveState", "SubState", "MainPID", "ExecMainStatus", "NRestarts"`} {
		if !strings.Contains(body, want) {
			t.Errorf("reloadCell lacks %s", want)
		}
	}
}

// The smoke's policy (the shipped one, rewritten, with the operator and bob added) is a policy port49d
// loads, and it grants bob: the admin cell mints as bob after an unproved revoke.
func TestTheSmokesPolicyGrantsBob(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "systemd", "config", "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Policy(string(body), "172.30.49.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p, err = shapetest.WithGrantedSubject(p, "bob", "user:bob@example.com", "all_devices", "network_admin")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse([]byte(p), policy.Env{})
	if err != nil {
		t.Fatalf("the smoke's policy does not load: %v", err)
	}
	if !strings.Contains(fmt.Sprintf("%+v", pol), "bob@example.com") {
		t.Error("the loaded policy does not name bob")
	}
}

func TestKeyDirIsTheShippedLineWithItsDirectoryReplaced(t *testing.T) {
	out, err := KeyDir(shipped(t, "config", "port49d.yaml"), "/run/credentials/port49d.service")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Refs struct {
			FileDir string `yaml:"file_dir"`
		} `yaml:"key_secret_refs"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("the result is not YAML (a second key_secret_refs would be a duplicate key): %v", err)
	}
	if doc.Refs.FileDir != "/run/credentials/port49d.service" {
		t.Errorf("file_dir = %q", doc.Refs.FileDir)
	}
	if strings.Count(out, "key_secret_refs") != 1 {
		t.Errorf("key_secret_refs appears %d times", strings.Count(out, "key_secret_refs"))
	}
	for _, drift := range []string{
		"key_secret_refs: {file_dir: /etc/port49/keys, extra: x}\n",
		"key_secret_refs: {file_dir: /somewhere/else}\n",
	} {
		if _, err := KeyDir(drift, "/d"); err == nil {
			t.Errorf("a config of %q was accepted", drift)
		}
	}
}

func TestRefusalPhrasesAreTheProductsOwnWords(t *testing.T) {
	for _, r := range Refusals {
		if r.Source == "" {
			continue // the operating system's words
		}
		b, err := os.ReadFile(filepath.Join(kindtest.Root(), r.Source))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), r.Phrase) {
			t.Errorf("%q is not in %s: the category %q would never match", r.Phrase, r.Source, r.Category)
		}
	}
}

func TestRenderedNeedsTheDirectoryAndTheFile(t *testing.T) {
	for out, want := range map[string]bool{
		"cred_dir=yes\ncred_file=yes\n":                        true,
		"cred_dir=yes\ncred_file=no\n":                         false,
		"cred_dir=no\ncred_file=no\n":                          false,
		"CREDENTIALS_DIRECTORY=[/run/credentials/x.service]\n": false,
		"": false,
	} {
		if got := Rendered(out); got != want {
			t.Errorf("Rendered(%q) = %v, want %v", out, got, want)
		}
	}
}

func TestUnitPropertiesAreTheServiceKeysWithoutTheCommandsAndTheRestartPolicy(t *testing.T) {
	got := UnitProperties("# c\n[Unit]\nAfter=x\n[Service]\nType=simple\nUser=port49d\nExecStart=/bin/x\nExecReload=/bin/y\n" +
		"Restart=on-failure\nRestartSec=10s\n# a comment\nNoNewPrivileges=yes\nRestrictAddressFamilies=AF_INET AF_INET6\n[Install]\nWantedBy=multi-user.target\n")
	want := []string{"User=port49d", "NoNewPrivileges=yes", "RestrictAddressFamilies=AF_INET AF_INET6"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("UnitProperties = %q, want %q", got, want)
	}
	shipped := UnitProperties(shipped(t, "port49d.service"))
	has := func(p string) bool {
		for _, g := range shipped {
			if g == p {
				return true
			}
		}
		return false
	}
	if !has("ProtectSystem=true") || !has("PrivateTmp=yes") || has("ExecStart=/usr/bin/port49d --config /etc/port49/port49d.yaml") {
		t.Errorf("the shipped unit's properties: %q", shipped)
	}
}

func TestCategoryNamesTheRefusalFromTheProductsWords(t *testing.T) {
	for msg, want := range map[string]string{
		"open /x/k: permission denied":                        "unreadable: permission denied",
		"/x/k is owned by uid 5; whoever can write it":        "refused: the owner is neither port49d nor root",
		"/x/k is group-readable by gid 0, which this process": "refused: the file's group is not one port49d is in",
		"something else": "other",
	} {
		if got := Category(msg); got != want {
			t.Errorf("Category(%q) = %q, want %q", msg, got, want)
		}
	}
}

func TestReportDescribesTheDirectoryAndTheFileAndNeverTheBytes(t *testing.T) {
	dir := t.TempDir()
	const bytesOfTheFile = "THE-KEY-BYTES-0123456789"
	if err := os.WriteFile(filepath.Join(dir, "tacacs_v1"), []byte(bytesOfTheFile), 0o400); err != nil {
		t.Fatal(err)
	}
	var within string
	lines := Report(dir, "tacacs_v1", func(path, w string, max int64) ([]byte, error) {
		within = w
		return []byte(bytesOfTheFile), nil
	})
	out := strings.Join(lines, "\n")
	if strings.Contains(out, bytesOfTheFile) {
		t.Fatalf("the report holds the key bytes:\n%s", out)
	}
	for _, want := range []string{"read: ok", "dir: ", "file: ", "mode -r--------", "acl=none", "uid="} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	if within != dir {
		t.Errorf("read within %q, want the credentials directory itself %q (livekeys passes file_dir)", within, dir)
	}
	bad := strings.Join(Report(dir, "tacacs_v1", func(string, string, int64) ([]byte, error) {
		return nil, errors.New("open " + dir + "/tacacs_v1: permission denied")
	}), "\n")
	if !strings.Contains(bad, "read: unreadable: permission denied") || strings.Contains(bad, dir+"/tacacs_v1: ") {
		t.Errorf("a refusal is reported as its category only:\n%s", bad)
	}
}

func TestHostedRunnerIsOnlyAGitHubHostedRunner(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	for name, tc := range map[string]struct {
		get  func(string) string
		want bool
	}{
		"hosted":            {env("GITHUB_ACTIONS", "true", "RUNNER_ENVIRONMENT", "github-hosted"), true},
		"self-hosted":       {env("GITHUB_ACTIONS", "true", "RUNNER_ENVIRONMENT", "self-hosted"), false},
		"actions unset":     {env("RUNNER_ENVIRONMENT", "github-hosted"), false},
		"environment unset": {env("GITHUB_ACTIONS", "true"), false},
		"a dev box":         {env(), false},
		"actions false":     {env("GITHUB_ACTIONS", "false", "RUNNER_ENVIRONMENT", "github-hosted"), false},
	} {
		if got := HostedRunner(tc.get); got != tc.want {
			t.Errorf("%s: HostedRunner = %v, want %v", name, got, tc.want)
		}
	}
}

func TestFormatACLWritesNumericTagIDPerms(t *testing.T) {
	entry := func(tag, perm uint16, id uint32) []byte {
		return []byte{byte(tag), byte(tag >> 8), byte(perm), byte(perm >> 8), byte(id), byte(id >> 8), byte(id >> 16), byte(id >> 24)}
	}
	raw := []byte{2, 0, 0, 0}
	for _, e := range [][]byte{entry(1, 4, 0xffffffff), entry(2, 4, 999), entry(4, 0, 0xffffffff), entry(8, 5, 1001), entry(0x10, 4, 0xffffffff), entry(0x20, 0, 0xffffffff)} {
		raw = append(raw, e...)
	}
	got, err := FormatACL(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := "user::r--, user:999:r--, group::---, group:1001:r-x, mask::r--, other::---"; got != want {
		t.Errorf("FormatACL = %q, want %q", got, want)
	}
	for name, bad := range map[string][]byte{"empty": nil, "version 1": {1, 0, 0, 0}, "truncated": append([]byte{2, 0, 0, 0}, 1, 0, 4), "unknown tag": append([]byte{2, 0, 0, 0}, entry(3, 4, 0)...), "perm past rwx": append([]byte{2, 0, 0, 0}, entry(1, 8, 0)...)} {
		if _, err := FormatACL(bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
