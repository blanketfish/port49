package shapetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/sot/sottest"
	"github.com/blanketfish/port49/internal/testpki"
)

var (
	fileLine     = regexp.MustCompile(`(?m)^inventory_file: .*\n`)
	serviceBlock = regexp.MustCompile(`(?m)^# inventory:\n(?:#  +[^\n]*\n)+`)
)

// UseInventoryService is the shipped port49d.yaml or port49-broker.yaml after the step of "First sync" that moves it to
// port49-inventory: the commented inventory: block is in force, and no inventory_file line is left (the shipped file
// has none: its default applies only without the service).
func UseInventoryService(body string) (string, error) {
	block := serviceBlock.FindString(body)
	if block == "" || len(fileLine.FindAllString(body, -1)) > 1 {
		return "", errors.New("shapetest: the config has no commented inventory: block, or more than one inventory_file line")
	}
	live := regexp.MustCompile(`(?m)^# `).ReplaceAllString(block, "")
	return fileLine.ReplaceAllString(strings.Replace(body, block, live, 1), ""), nil
}

// WithKeyGroup is policy with one more key group at the end: the addresses of cidr use the key set ref.
func WithKeyGroup(policy, cidr, ref string) (string, error) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(policy), &doc); err != nil {
		return "", err
	}
	groups, ok := doc["key_groups"].([]any)
	if !ok {
		return "", errors.New("shapetest: the policy has no key_groups: list")
	}
	doc["key_groups"] = append(groups, map[string]any{"match": map[string]any{"cidr": cidr}, "key_ref": ref})
	b, err := yaml.Marshal(doc)
	return string(b), err
}

// WithNetBox is a shipped port49-inventory.yaml with the NetBox at url.
func WithNetBox(body, url string) (string, error) {
	out := strings.Replace(body, "url: https://netbox.example.com\n", "url: "+url+"\n", 1)
	if out == body {
		return "", errors.New("shapetest: port49-inventory.yaml names no NetBox to rewrite")
	}
	return out, nil
}

// NetBoxToken is what the cells write as the token: the recorded NetBox takes any.
const NetBoxToken = "not-a-real-token\n"

// NetBox is the recorded NetBox on one of this host's addresses, which a container or a unit in one reaches.
type NetBox struct {
	URL string
	CA  []byte // PEM
	*sottest.Server
	serve func(devices int) *sottest.Server
}

// NewNetBox is a NetBox at ip and port that doesn't answer until Serve.
func NewNetBox(t *testing.T, ip, port string) *NetBox {
	t.Helper()
	from, until := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	ca, err := testpki.NewCA("netbox CA", from, until)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(testpki.Leaf{CommonName: "netbox", IPs: []net.IP{net.ParseIP(ip)}, NotBefore: from, NotAfter: until})
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(ip, port)
	return &NetBox{URL: "https://" + addr, CA: ca.PEM(), serve: func(devices int) *sottest.Server {
		t.Helper()
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("a NetBox at %s: %v", addr, err)
		}
		return sottest.NewOn(t, "netbox-4", devices, l, cert)
	}}
}

// Serve answers from now on with the first devices of the fleet. self is the address that this host has for port49d: the first
// device, leaf-01, has it.
func (n *NetBox) Serve(devices int, self string) {
	if n.Server == nil {
		n.Server = n.serve(devices)
	}
	n.SetDevices(devices)
	n.SetAddr(1, self+"/32")
}

// FleetCIDR has the addresses of the fleet's devices, all but the first.
const FleetCIDR = "10.5.0.0/16"

// FleetFile is an inventory file with this host, at self, as smoke1, and eleven devices that the NetBox has too.
func FleetFile(self string) string {
	file := "devices:\n  - {name: smoke1, platform: arista_eos, addresses: [" + self + "]}\n"
	for i := 2; i <= 12; i++ {
		file += fmt.Sprintf("  - {name: %s, platform: arista_eos, addresses: [%s]}\n", sottest.Name(i), strings.TrimSuffix(sottest.Addr(i, 5), "/32"))
	}
	return file
}

// Move is a running install that has just been switched from FleetFile to port49-inventory.
type Move struct {
	NetBox         *NetBox // serving two devices
	Self           string  // this host's address for port49d
	Daemon, Broker string  // metrics addresses
	// Brokers are the metrics addresses of the other brokers, if there are any. A login goes to one broker, and it can depend on what
	// another one has.
	Brokers []string
	// Login logs in on device, and fails the test if that isn't accepted.
	Login func(when, device string)
	// Sync is `port49-inventory sync` with args on the service's own host.
	Sync func(args ...string) (string, error)
}

// Taken waits until port49d and every broker have the same inventory, newer than number after, and returns its number.
func (m Move) Taken(t *testing.T, after float64) float64 {
	t.Helper()
	var seq float64
	WaitFor(t, fmt.Sprintf("port49d and the brokers to take an inventory after %v", after), 2*time.Minute, func() bool {
		seq = Gauge(t, m.Daemon, "port49_inventory_bundle_sequence")
		if seq <= after || Gauge(t, m.Daemon, "port49_inventory_bundle_refused") != 0 {
			return false
		}
		for _, at := range append([]string{m.Broker}, m.Brokers...) {
			if Gauge(t, at, "port49_inventory_bundle_sequence") != seq || Gauge(t, at, "port49_inventory_bundle_refused") != 0 {
				return false
			}
		}
		return true
	})
	return seq
}

// Run takes the move from a NetBox that shows too few devices to one that shows them all. It returns the
// number of the inventory.
func (m Move) Run(t *testing.T, filtered func(string) string) float64 {
	t.Helper()
	// Two devices in place of twelve: both readers refuse that inventory and go on.
	for _, at := range []string{m.Daemon, m.Broker} {
		WaitFor(t, "the reader at "+at+" to refuse an inventory without most devices", 2*time.Minute, func() bool {
			return Gauge(t, at, "port49_inventory_bundle_refused") == 1
		})
	}
	m.Login("with a NetBox that has too few devices", "smoke1")

	// The token sees them all now. smoke1 goes, and leaf-01, which no file had, comes.
	m.NetBox.Serve(12, m.Self)
	if out, err := m.Sync(); err != nil {
		t.Fatalf("sync: %v: %s", err, filtered(out))
	}
	seq := m.Taken(t, 0)
	m.Login("on a device that only NetBox has", "leaf-01")
	return seq
}

// Held gives four devices another address, one more than the limit, so the service holds them until someone approves it. seq is
// the number of the inventory before, and Held returns the new one.
func (m Move) Held(t *testing.T, seq float64, filtered func(string) string) float64 {
	t.Helper()
	for i := 2; i <= 5; i++ {
		m.NetBox.SetAddr(i, fmt.Sprintf("10.5.9.%d/32", i))
	}
	out, err := m.Sync("--dry-run", "--json")
	id := regexp.MustCompile(`"approve_id": *"([0-9a-f]{16})"`).FindStringSubmatch(out)
	if err == nil || id == nil {
		t.Fatalf("the dry run must hold the four changes (%v): %s %s", err, decode(out), filtered(out))
	}
	if out, err := m.Sync("--approve", id[1]); err != nil {
		t.Fatalf("approving the held changes: %v: %s", err, filtered(out))
	}
	return m.Taken(t, seq)
}

// exitOne is whether err is a command that ended with exit status 1, which is what a dry run that would hold something says. Any other
// failure, a refused connection or a crash, is not the answer that the cell waits for.
func exitOne(err error) bool {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode() == 1
	}
	return err != nil && strings.Contains(err.Error(), "exit status 1")
}

// entry is a device of the answer's lists with its reasons: an entry has one for each device, however many reasons it has.
type entry struct {
	Device  string   `json:"device"`
	Reasons []string `json:"reasons"`
}

// answer is the fields of the service's --json answer that the cells read.
type answer struct {
	ID       string  `json:"approve_id"`
	Held     []entry `json:"held_removals"`
	Approved []entry `json:"approved_removals"`
}

// decode is the answer in out, the first JSON object that starts a line (the command may print a line before it); the zero answer if there is none.
func decode(out string) answer {
	for i := 0; i < len(out); i++ {
		if out[i] != '{' || i > 0 && out[i-1] != '\n' {
			continue
		}
		var a answer
		if err := json.NewDecoder(strings.NewReader(out[i:])).Decode(&a); err == nil {
			return a
		}
	}
	return answer{}
}

// list is the entries of a's list called key, "held_removals" or "approved_removals".
func (a answer) list(key string) []entry {
	if key == "approved_removals" {
		return a.Approved
	}
	return a.Held
}

// String is each device of the lists with its reasons, for a failure: the one-line JSON itself is dropped by the filters.
func (a answer) String() string {
	var b strings.Builder
	for _, l := range []struct {
		key     string
		entries []entry
	}{{"held_removals", a.Held}, {"approved_removals", a.Approved}} {
		fmt.Fprintf(&b, "%s:", l.key)
		for _, e := range l.entries {
			fmt.Fprintf(&b, " %s[%s]", e.Device, strings.Join(e.Reasons, ","))
		}
		if len(l.entries) == 0 {
			b.WriteString(" none")
		}
		b.WriteString("; ")
	}
	return b.String() + "approve_id: " + a.ID
}

// has is whether the answer in out lists name under key, in whatever form the encoder wrote it.
func has(out, key, name string) bool {
	return slices.ContainsFunc(decode(out).list(key), func(e entry) bool { return e.Device == name })
}

// Removed takes the last two of the twelve devices out of NetBox, which is more than the limit, so the service keeps them as they were and
// publishes the rest. One is approved alone with --device, then the rest of the list. seq is the number of the inventory before, and
// Removed returns the new one. port49d and the broker never refuse a list, and their own limit stays as it was. Each approval's answer
// must name what went and what still waits, so that a device that was not taken out fails the cell. The logins are on leaf-01: this host's
// address belongs to it, so a login can't show a removed device gone, and the answers do.
func (m Move) Removed(t *testing.T, seq float64, filtered func(string) string) float64 {
	t.Helper()
	first, second := sottest.Name(11), sottest.Name(12)
	idOf := regexp.MustCompile(`"approve_id": *"([0-9a-f]{16})"`)
	m.NetBox.SetDevices(10)
	out, err := m.Sync("--dry-run", "--json")
	id := idOf.FindStringSubmatch(out)
	if !exitOne(err) || id == nil || !has(out, "held_removals", first) || !has(out, "held_removals", second) {
		t.Fatalf("the dry run must exit 1 and keep the two removals waiting (%v): %s %s", err, decode(out), filtered(out))
	}
	if out, err := m.Sync(); err != nil {
		t.Fatalf("a sync that leaves two removals waiting must end well: %v: %s", err, filtered(out))
	}
	seq = m.Taken(t, seq)
	m.Login("on a device that is still served while two others wait for approval", "leaf-01")
	out, err = m.Sync("--approve", id[1], "--device", first, "--json")
	if err != nil && !exitOne(err) || !has(out, "approved_removals", first) || has(out, "approved_removals", second) || !has(out, "held_removals", second) {
		t.Fatalf("approving %s alone must take it out and leave %s waiting (%v): %s %s", first, second, err, decode(out), filtered(out))
	}
	seq = m.Taken(t, seq)
	m.Login("after one removal was approved", "leaf-01")
	out, err = m.Sync("--dry-run", "--json")
	id = idOf.FindStringSubmatch(out)
	if !exitOne(err) || id == nil || has(out, "held_removals", first) || !has(out, "held_removals", second) {
		t.Fatalf("the dry run must keep only %s waiting, under a new ID (%v): %s %s", second, err, decode(out), filtered(out))
	}
	out, err = m.Sync("--approve", id[1], "--json")
	if err != nil || !has(out, "approved_removals", second) || len(decode(out).Held) != 0 {
		t.Fatalf("approving the rest must take %s out and leave nothing waiting (%v): %s %s", second, err, decode(out), filtered(out))
	}
	return m.Taken(t, seq)
}
