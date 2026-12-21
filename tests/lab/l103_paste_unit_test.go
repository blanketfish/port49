//go:build lab

package lab

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blanketfish/port49/tests/lab/labpcap"
)

// l103FakeEnv is L103's environment on a fake XR router whose servers never answer: the file is rendered with the two silent
// addresses, as TestL103 renders it, and a connection from the lab host to either gets no answer.
func l103FakeEnv(t *testing.T) (*l100Env, *fakeXR) {
	t.Helper()
	l103Set(t)
	l103NoDocker(t)
	oldDial, oldWait := l103Dial, l103Wait
	l103Dial = func(string) error { return l103TimedOut }
	l103Wait = 5 * time.Second
	t.Cleanup(func() { l103Dial, l103Wait = oldDial, oldWait })
	v, r := fakeXREnv(t)
	withFakeConsole(t, v, r)
	r.silent, r.silentWait = true, 300*time.Millisecond
	return v, r
}

// l103TimedOut is how a connection to a silent address ends: no answer before the deadline.
var l103TimedOut error = &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}

// l103NoDocker plays docker for a test: no container is ever started. It returns the argument lists docker was called with.
func l103NoDocker(t *testing.T) *[][]string {
	t.Helper()
	var calls [][]string
	old := l103Docker
	l103Docker = func(args ...string) ([]byte, error) { calls = append(calls, args); return nil, nil }
	t.Cleanup(func() { l103Docker = old; l103Mu.Lock(); l103Started = nil; l103Mu.Unlock() })
	return &calls
}

// The silent server is one container per address, on the lab network at that address, from the lab's pinned image, with no route
// back; a stale one of the same name is removed first, and the run removes only what it started, by name.
func TestL103TheSilentContainersAreStartedAndRemovedByName(t *testing.T) {
	calls := l103NoDocker(t)
	if err := l103StartSilent(l103Silent); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 4 {
		t.Fatalf("docker was called %d times, want a remove and a run per address: %v", len(*calls), *calls)
	}
	for i, a := range l103Silent {
		name := "port49-l103-silent-" + string(rune('1'+i))
		rm, run := strings.Join((*calls)[2*i], " "), strings.Join((*calls)[2*i+1], " ")
		if rm != "rm -f "+name {
			t.Errorf("before the start: %q", rm)
		}
		for _, want := range []string{"run -d --rm --name " + name + " ", "--network port49-lab --ip " + a + " ", "--cap-add NET_ADMIN", "@sha256:",
			"ip route add blackhole 172.100.100.0/25; ip route add blackhole 172.100.100.128/25; sleep "} {
			if !strings.Contains(run, want) {
				t.Errorf("the run of %s lacks %q: %s", name, want, run)
			}
		}
		if strings.Contains(run, "iptables") || strings.Contains(run, "--privileged") || strings.Contains(run, "--network host") {
			t.Errorf("the run of %s reaches further than its own routes: %s", name, run)
		}
	}
	*calls = nil
	l103RemoveSilent()
	l103RemoveSilent() // a second call removes nothing
	if got := *calls; len(got) != 2 || strings.Join(got[0], " ") != "rm -f port49-l103-silent-1" || strings.Join(got[1], " ") != "rm -f port49-l103-silent-2" {
		t.Errorf("the removal: %v", got)
	}
	if err := l103StartSilent([]string{"172.100.100.1"}); err == nil {
		t.Error("a container was started at an address that is not a silent one")
	}
	// A container that does not start ends the start, and is still removed with the others.
	*calls = nil
	l103Docker = func(args ...string) ([]byte, error) {
		*calls = append(*calls, args)
		if args[0] == "run" {
			return []byte("no such network"), errors.New("exit status 125")
		}
		return nil, nil
	}
	if err := l103StartSilent(l103Silent); err == nil || len(*calls) != 2 {
		t.Errorf("a failed start went on: %v, %v", err, *calls)
	}
	if f := l103CaptureExtra(l103Silent[:1]); f != " or (icmp and (src host 172.100.100.253))" {
		t.Errorf("the capture's extra filter: %q", f)
	}
}

// l103Packet is one TCP packet of an Ethernet savefile.
type l103Packet struct {
	src, dst string
	flags    byte
}

// l103Pcap writes pkts as tcpdump would, port 49 on the server's side of each.
func l103Pcap(t *testing.T, pkts []l103Packet) string {
	t.Helper()
	return l103PcapAt(t, time.Unix(1_700_000_000, 0), time.Second, pkts)
}

// l103Join is the captures at paths as one: the records of each, in the order given.
func l103Join(t *testing.T, paths ...string) string {
	t.Helper()
	var b []byte
	for i, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			raw = raw[24:]
		}
		b = append(b, raw...)
	}
	path := filepath.Join(t.TempDir(), "l103-joined.pcap")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// l103PcapAt is l103Pcap with the first packet stamped at and each next one step later.
func l103PcapAt(t *testing.T, at time.Time, step time.Duration, pkts []l103Packet) string {
	t.Helper()
	var b bytes.Buffer
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 262144)
	binary.LittleEndian.PutUint32(hdr[20:], uint32(labpcap.LinkEthernet))
	b.Write(hdr)
	for i, p := range pkts {
		pkt := make([]byte, 14+20+20)
		binary.BigEndian.PutUint16(pkt[12:], 0x0800)
		ip := pkt[14:]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:], 40)
		ip[8], ip[9] = 64, 6
		copy(ip[12:16], net.ParseIP(p.src).To4())
		copy(ip[16:20], net.ParseIP(p.dst).To4())
		tcp := ip[20:]
		binary.BigEndian.PutUint16(tcp[0:], 40000)
		binary.BigEndian.PutUint16(tcp[2:], 49)
		tcp[12], tcp[13] = 5<<4, p.flags
		rec := make([]byte, 16)
		stamp := at.Add(time.Duration(i) * step)
		binary.LittleEndian.PutUint32(rec[0:], uint32(stamp.Unix()))
		binary.LittleEndian.PutUint32(rec[4:], uint32(stamp.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(pkt)))
		b.Write(rec)
		b.Write(pkt)
	}
	path := filepath.Join(t.TempDir(), "l103.pcap")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The cell pastes the file with the two silent addresses as its servers, and times a login and each command over SSH and on the
// console.
func TestL103TheCellTimesBreakGlassOnAFakeXR(t *testing.T) {
	v, r := l103FakeEnv(t)
	file := strings.Join(v.lines, "\n")
	for _, a := range l103Silent {
		if !strings.Contains(file, "tacacs-server host "+a+" ") || !strings.Contains(file, " server "+a) {
			t.Errorf("the file does not name %s as a server:\n%s", a, v.n.mask(file))
		}
	}
	for _, a := range l88Servers {
		if strings.Contains(file, "host "+a+" ") {
			t.Errorf("the file still names %s, where port49d or the lab host answers", a)
		}
	}
	if v.n.id != "L103" {
		t.Errorf("the note is %s's, not L103's", v.n.id)
	}
	v.cellSilent()
	o := v.cell100("N")
	if o == nil || o.Missing != "" {
		t.Fatalf("the cell did not run: %+v", o)
	}
	if !r.aaaLogin() || !r.cmdAuth() {
		t.Fatalf("the router's config does not hold the file: %v", r.running)
	}
	slow := func(label string, n int) {
		t.Helper()
		got := 0
		for _, s := range o.Steps {
			if s.Label != label {
				continue
			}
			got++
			if !s.Answered || s.Took < r.silentWait {
				t.Errorf("%s (`%s`): answered %v after %s, want an answer after at least %s", label, s.Cmd, s.Answered, s.Took, r.silentWait)
			}
		}
		if got != n {
			t.Errorf("%d steps named %q, want %d", got, label, n)
		}
	}
	slow("the pasting session after the commit", 1)
	slow("SSH: break-glass login", 1)
	slow("SSH: show version", 3)
	slow("SSH: configure", 1)
	slow("SSH: commit", 1)
	slow("console: break-glass on the console", 1)
	slow("console: on the console", 6) // three show version, configure, the harmless line, commit
	if s := v.stepNamed(o, "before the paste, no AAA"); s == nil || !s.Answered {
		t.Errorf("no command was timed before the paste: %+v", s)
	}
	if !slicesContain(r.running, l103Harmless+" ssh") || !slicesContain(r.running, l103Harmless+" console") {
		t.Errorf("the harmless lines were not committed over SSH and on the console: %v", r.running)
	}
	wantFacts(t, o, "the commit of the file was accepted", "over SSH break-glass logged in after", "on the console break-glass: session",
		"port49 recorded nothing from the router", "before the paste a connection from the lab host to 172.100.100.253 port 49: no answer within",
		"after the cell a connection from the lab host to 172.100.100.254 port 49")
	if ev := l100Evidence(*o); !strings.Contains(ev, "SSH: show version (`show version`)") || !strings.Contains(ev, "[took ") {
		t.Errorf("the evidence does not show the times: %s", ev)
	}
}

func slicesContain(lines []string, want string) bool {
	for _, ln := range lines {
		if strings.TrimSpace(ln) == want {
			return true
		}
	}
	return false
}

// An address something answers on is no silent server: the cell stops before it pastes anything.
func TestL103AnAddressInUseStopsTheCellBeforeThePaste(t *testing.T) {
	for name, dial := range map[string]error{"accepted": nil, "refused": syscall.ECONNREFUSED, "no container": syscall.EHOSTUNREACH} {
		t.Run(name, func(t *testing.T) {
			v, r := l103FakeEnv(t)
			l103Dial = func(addr string) error {
				if addr == l103Silent[1] {
					return dial
				}
				return l103TimedOut
			}
			v.cellSilent()
			o := v.cell100("N")
			if o == nil || !strings.HasPrefix(o.Missing, "server_address_in_use: "+l103Silent[1]) {
				t.Fatalf("the cell ran, or said something else: %+v", o)
			}
			if len(r.running) != 0 || len(o.Lines) != 0 {
				t.Errorf("lines were pasted: %v", r.running)
			}
		})
	}
}

// What a connection to a silent address may end as: no route (ARP unanswered) or a timeout. Anything else is an answer or unknown.
func TestL103UnansweredReadsTheDialError(t *testing.T) {
	old := l103Dial
	t.Cleanup(func() { l103Dial = old })
	for _, c := range []struct {
		err  error
		want string
		bad  bool
	}{
		{l103TimedOut, "no answer within", false},
		{syscall.EHOSTUNREACH, "", true}, // no answer to ARP: the silent container is not there
		{nil, "", true},
		{syscall.ECONNREFUSED, "", true},
		{errors.New("network is down"), "", true},
	} {
		l103Dial = func(string) error { return c.err }
		how, err := l103Unanswered("172.100.100.253")
		if (err != nil) != c.bad || !strings.Contains(how, c.want) {
			t.Errorf("%v: got %q, %v", c.err, how, err)
		}
	}
}

// The count reads addresses and flags only: packets from a server address, and the router's packets to one.
func TestL103CountsPacketsByAddress(t *testing.T) {
	router := "172.100.100.61"
	path := l103Pcap(t, []l103Packet{
		{router, l103Silent[0], tcpSYN}, {router, l103Silent[0], tcpSYN}, {router, l103Silent[1], tcpSYN},
		{"172.100.100.1", l103Silent[0], tcpSYN}, // the lab host's own check, not the router's
		{router, "172.100.100.1", tcpSYN}, {"127.0.0.1", "127.0.0.1", tcpSYN},
	})
	got, err := l103Count(path, router, l103Silent, time.Time{}, time.Time{})
	if err != nil || got != (l103Counts{Total: 6, From: 0, RouterTo: 3, RouterSYN: 3, OtherTo: 1}) {
		t.Errorf("got %+v, %v", got, err)
	}
	path = l103Pcap(t, []l103Packet{{router, l103Silent[1], tcpSYN}, {l103Silent[1], router, tcpRST | tcpACK}})
	got, err = l103Count(path, router, l103Silent, time.Time{}, time.Time{})
	if err != nil || got.From != 1 {
		t.Errorf("a packet from a server address was not counted: %+v, %v", got, err)
	}
	// A window keeps only the packets taken inside it: the fake capture stamps one packet a second from 1700000000.
	at := time.Unix(1_700_000_000, 0)
	path = l103Pcap(t, []l103Packet{{router, l103Silent[0], tcpSYN}, {router, l103Silent[0], tcpSYN}, {router, l103Silent[0], tcpSYN}})
	if got, err = l103Count(path, router, l103Silent, at.Add(500*time.Millisecond), at.Add(1500*time.Millisecond)); err != nil || got.RouterSYN != 1 {
		t.Errorf("the window kept %+v, %v; want the one SYN inside it", got, err)
	}
	// SYNs and the different source ports they came from (every packet of the fake capture has the same port).
	if syns, ports, err := l103Opens(path, router, l103Silent, at, at.Add(time.Hour)); err != nil || syns != 3 || ports != 1 {
		t.Errorf("opens: %d SYNs from %d ports, %v; want 3 from 1", syns, ports, err)
	}
	if _, err := l103Count(filepath.Join(t.TempDir(), "none.pcap"), router, l103Silent, time.Time{}, time.Time{}); err == nil {
		t.Error("a capture that is not there was counted")
	}
}

// A packet from a server address means something answered: the cell is not measured and the run is told so.
func TestL103APacketFromAServerAddressUnmeasuresTheCell(t *testing.T) {
	v, _ := l103FakeEnv(t)
	v.cellSilent()
	v.flushCap = func() bool { return true }
	v.l.capAbs = l103Pcap(t, []l103Packet{{v.addr, l103Silent[0], tcpSYN}, {l103Silent[0], v.addr, tcpSYN | tcpACK}})
	if err := v.silentProof(); err == nil {
		t.Fatal("a capture with an answer from a server address was taken as proof")
	}
	if o := v.cell100("N"); o == nil || !strings.HasPrefix(o.Missing, "a_server_address_answered") {
		t.Errorf("the cell still counts: %+v", o)
	}
}

// With no packet from either address the proof holds, and the note says what the capture held.
func TestL103NoPacketFromAServerAddressIsTheProof(t *testing.T) {
	v, _ := l103FakeEnv(t)
	v.cellSilent()
	flushed := 0
	v.flushCap = func() bool { flushed++; return true }
	v.l.capAbs = l103Pcap(t, []l103Packet{{v.addr, l103Silent[0], tcpSYN}, {v.addr, l103Silent[1], tcpSYN}})
	if err := v.silentProof(); err != nil || flushed != 1 {
		t.Fatalf("the proof failed: %v (flushed %d times)", err, flushed)
	}
	if o := v.cell100("N"); o == nil || o.Missing != "" {
		t.Fatalf("the cell does not count: %+v", o)
	}
	v.finishSilent()
	out, err := v.n.render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# L103:", "L103's first paste on IOS XR", "no packet came from 172.100.100.253 or 172.100.100.254", "2 packets to them, 2 of them SYNs", "| N | OBSERVED |", "[took "} {
		if !strings.Contains(out, want) {
			t.Errorf("the note lacks %q:\n%s", want, out)
		}
	}
	// A capture with no SYN of the router's to a server address shows nothing: the cell does not count.
	v.l.capAbs = l103Pcap(t, []l103Packet{{v.addr, "172.100.100.1", tcpSYN}})
	if err := v.silentProof(); err == nil || v.cell100("N").Missing == "" {
		t.Errorf("a capture with no SYN to a server address was taken as proof: %v", err)
	}
	// A capture that cannot be read is no proof.
	v.l.capAbs = filepath.Join(t.TempDir(), "gone.pcap")
	if err := v.silentProof(); err == nil {
		t.Error("a capture that cannot be read was taken as proof")
	}
}

// The silent container runs the image the Dockerfile pins, by the same digest: the lab host has it, and nothing is pulled by tag.
func TestL103TheSilentImageIsTheDockerfilesAlpine(t *testing.T) {
	real, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(real, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	_, digest, ok := strings.Cut(l82Alpine, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		t.Fatalf("the silent image is not named by a digest: %s", l82Alpine)
	}
	pinned := false
	for _, ln := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(ln); len(f) >= 2 && f[0] == "FROM" && strings.HasPrefix(f[1], "alpine") {
			pinned = pinned || strings.HasSuffix(f[1], "@"+digest)
		}
	}
	if !pinned {
		t.Errorf("no `FROM alpine...@%s` in the Dockerfile: the silent container and the Dockerfile must name the same Alpine image", digest)
	}
	calls := l103NoDocker(t)
	if err := l103StartSilent(l103Silent[:1]); err != nil || !slices.Contains((*calls)[1], l82Alpine) {
		t.Errorf("the container is not run from that image: %v, %v", err, *calls)
	}
}
