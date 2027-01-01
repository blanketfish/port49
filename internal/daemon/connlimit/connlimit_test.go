package connlimit

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"time"
)

// serve runs ln's accept loop and says "k" on every connection it hands
// out, so a client learns at once whether it was taken (a byte) or refused
// (end of stream). The connections are kept so a test can close them.
type served struct {
	ln net.Listener
	mu sync.Mutex
	cs []net.Conn
}

func serve(t *testing.T, l Limits, onRefuse func(Reason)) *served {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &served{ln: New(raw, l, onRefuse)}
	t.Cleanup(func() { s.ln.Close() })
	go func() {
		for {
			c, err := s.ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.cs = append(s.cs, c)
			s.mu.Unlock()
			c.Write([]byte("k"))
		}
	}()
	return s
}

// dial connects from the loopback address 127.0.<a>.<b>.
func (s *served) dial(t *testing.T, a, b int) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, byte(a), byte(b))}, Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// taken reports whether c was handed out: it reads the byte, or the end.
func taken(t *testing.T, c net.Conn) bool {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var b [1]byte
	_, err := io.ReadFull(c, b[:])
	return err == nil
}

// closed reports whether the server has closed c (after its byte).
func closed(t *testing.T, c net.Conn) bool {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var b [1]byte
	_, err := c.Read(b[:])
	return err == io.EOF || (err != nil && !isTimeout(err))
}

// waitFor yields until ok, up to 20 s: the listener's accept loop is a
// goroutine, and nothing else says when it has seen a connection.
func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	end := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(end) {
			t.Fatal("the listener did not reach the state this test needs")
		}
		runtime.Gosched()
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// An address at its limit keeps that many: its new connection is taken and
// its own oldest silent one is closed. Another address is not touched.
func TestOneAddressKeepsItsLimitAndGivesUpItsOldest(t *testing.T) {
	var gone atomic.Int64
	s := serve(t, Limits{PerAddr: 3, Total: 100}, func(r Reason) {
		if r == PerAddress {
			gone.Add(1)
		}
	})
	var mine []net.Conn
	for i := 0; i < 3; i++ {
		c := s.dial(t, 1, 1)
		if !taken(t, c) {
			t.Fatalf("connection %d of one address was refused under its limit", i+1)
		}
		mine = append(mine, c)
	}
	other := s.dial(t, 1, 2)
	if !taken(t, other) {
		t.Fatal("another address was refused")
	}
	fourth := s.dial(t, 1, 1)
	if !taken(t, fourth) {
		t.Fatal("a fourth connection of one address was refused")
	}
	if !closed(t, mine[0]) {
		t.Fatal("the address's oldest silent connection stayed open")
	}
	waitFor(t, func() bool { return gone.Load() == 1 })
	for i, c := range []net.Conn{mine[1], mine[2], other} {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); err == io.EOF {
			t.Fatalf("connection %d was closed though it was not the oldest of the address that asked", i)
		}
	}
}

func TestFullTotalGivesWayToAnAddressHoldingNone(t *testing.T) {
	var mu sync.Mutex
	got := map[Reason]int{}
	s := serve(t, Limits{PerAddr: 4, Total: 8}, func(r Reason) { mu.Lock(); got[r]++; mu.Unlock() })
	var first []net.Conn
	for i := 0; i < 8; i++ { // eight addresses, one each: nobody is over a share
		c := s.dial(t, 2, i)
		if !taken(t, c) {
			t.Fatalf("address %d refused before the total was reached", i)
		}
		first = append(first, c)
	}
	probe := s.dial(t, 3, 1) // holds none
	if !taken(t, probe) {
		t.Fatal("an address holding none was refused because other addresses filled the total")
	}
	gone := 0
	for _, c := range first {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		var b [1]byte
		if _, err := c.Read(b[:]); err == io.EOF {
			gone++
		}
	}
	if gone != 1 {
		t.Fatalf("%d held connections were closed to make room, want 1", gone)
	}
	mu.Lock()
	defer mu.Unlock()
	if got[Evicted] != 1 {
		t.Fatalf("evicted counted %d times, want 1 (%v)", got[Evicted], got)
	}
}

func TestTheBusiestAddressLosesItsOldest(t *testing.T) {
	s := serve(t, Limits{PerAddr: 4, Total: 8}, nil)
	var light []net.Conn // older than every connection of the busy address
	for i := 0; i < 4; i++ {
		c := s.dial(t, 5, i)
		taken(t, c)
		light = append(light, c)
	}
	var heavy []net.Conn
	for i := 0; i < 4; i++ {
		c := s.dial(t, 4, 1)
		taken(t, c)
		heavy = append(heavy, c)
	}
	if !taken(t, s.dial(t, 6, 1)) {
		t.Fatal("a new address was refused")
	}
	if !closed(t, heavy[0]) {
		t.Fatal("the oldest connection of the address holding most was kept")
	}
	for i, c := range append(heavy[1:], light...) {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		var b [1]byte
		if _, err := c.Read(b[:]); err == io.EOF {
			t.Fatalf("connection %d was closed, only the busiest address's oldest should be", i)
		}
	}
}

func TestAnAddressHoldingConnectionsCannotPushOthersOut(t *testing.T) {
	s := serve(t, Limits{PerAddr: 4, Total: 4}, nil)
	var held []net.Conn
	for i := 0; i < 4; i++ {
		c := s.dial(t, 7, i)
		taken(t, c)
		held = append(held, c)
	}
	// 7.2 holds one, as every other does: its new connection takes the place
	// of its own old one and of nobody else's.
	if !taken(t, s.dial(t, 7, 2)) {
		t.Fatal("an address holding one connection was refused a second")
	}
	if !closed(t, held[2]) {
		t.Fatal("the address's own old connection stayed open")
	}
	for i, c := range []net.Conn{held[0], held[1], held[3]} {
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		var b [1]byte
		if _, err := c.Read(b[:]); err == io.EOF {
			t.Fatalf("connection %d of another address was closed for a connection of an address that holds as many", i)
		}
	}
}

// A probe from an address that already holds a scrape's idle connection is
// answered while 255 other addresses fill the port.
func TestAProbeBesideOneConnectionOfItsOwnIsAnswered(t *testing.T) {
	s := serve(t, Limits{PerAddr: 16, Total: 256}, nil)
	scrape := s.dial(t, 9, 9)
	if !taken(t, scrape) {
		t.Fatal("the scrape was refused")
	}
	for i := 0; i < 255; i++ {
		taken(t, s.dial(t, 1+i/200, 1+i%200))
	}
	waitFor(t, func() bool { return s.ln.(*Listener).Held() == 256 })
	if !taken(t, s.dial(t, 9, 9)) {
		t.Fatal("the probe from an address that holds one connection was refused")
	}
	if !taken(t, s.dial(t, 9, 8)) {
		t.Fatal("the probe from an address that holds none was refused")
	}
}

func TestAConnectionThatIsBeingReadIsEvictedLast(t *testing.T) {
	s := serve(t, Limits{PerAddr: 4, Total: 4}, nil)
	var held []net.Conn
	for i := 0; i < 4; i++ {
		c := s.dial(t, 8, 1) // one address, four connections: the busiest
		taken(t, c)
		held = append(held, c)
	}
	// The oldest sends a byte: the server reads it, so the second is now the oldest silent one.
	if _, err := held[0].Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	srv := s.cs[0]
	s.mu.Unlock()
	srv.SetReadDeadline(time.Now().Add(10 * time.Second))
	var b [1]byte
	if _, err := srv.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	if !taken(t, s.dial(t, 9, 1)) {
		t.Fatal("a new address was refused")
	}
	if !closed(t, held[1]) {
		t.Fatal("the oldest silent connection was kept")
	}
	held[0].SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := held[0].Read(b[:]); err == io.EOF {
		t.Fatal("the connection that had just sent a byte was the one closed")
	}
}

// The probe of a kubelet comes from one address, over a fresh connection,
// while others fill the port. With the shipped limits it is answered
// whether one address holds its 16 or 300 addresses hold the 256.
func TestHealthIsAnsweredWhileTheLimitsAreFull(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	var refused [3]atomic.Int64
	go srv.Serve(New(raw, Metrics, func(r Reason) { refused[r].Add(1) }))
	t.Cleanup(func() { srv.Close() })
	addr := raw.Addr().String()

	probe := func(a, b int) error {
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, byte(a), byte(b))}}).DialContext}}
		resp, err := c.Get("http://" + addr + "/healthz")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
	silent := func(a, b int) net.Conn {
		c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, byte(a), byte(b))}}).Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}

	for i := 0; i < 40; i++ { // one address tries for more than its 16
		silent(10, 1)
	}
	waitFor(t, func() bool { return refused[PerAddress].Load() >= 24 }) // the listener has seen all forty
	if err := probe(10, 2); err != nil {
		t.Fatalf("health refused while one address held its limit: %v", err)
	}
	for i := 0; i < 300; i++ { // many addresses, one connection each
		silent(11+i/200, i%200)
	}
	waitFor(t, func() bool { return refused[Evicted].Load() >= 60 }) // 16 + 300 arrivals into 256 places
	if err := probe(13, 1); err != nil {
		t.Fatalf("health refused while 300 addresses held the whole port: %v", err)
	}
}

func TestServerSetsTheHeaderAndIdleTimeouts(t *testing.T) {
	s := Server(http.NotFoundHandler(), nil)
	if s.ReadHeaderTimeout != 10*time.Second || s.IdleTimeout != time.Minute {
		t.Fatalf("header timeout %v, idle timeout %v: want 10s and 1m", s.ReadHeaderTimeout, s.IdleTimeout)
	}
}

func TestCountNamesTheListenerAndTheReason(t *testing.T) {
	v := NewRefusals()
	f := Count(v, "metrics")
	f(Evicted)
	f(Evicted)
	f(PerAddress)
	if got := testutil.ToFloat64(v.WithLabelValues("metrics", "evicted")); got != 2 {
		t.Fatalf("evicted %v, want 2", got)
	}
	if got := testutil.ToFloat64(v.WithLabelValues("metrics", "per_address")); got != 1 {
		t.Fatalf("per_address %v, want 1", got)
	}
	if n := testutil.CollectAndCount(v); n != 3 {
		t.Fatalf("%d series, want the three reasons of one listener", n)
	}
}

// A handler that panics on a metrics port answers that request only: the
// program goes on and the next request is served.
func TestAPanickingHandlerLeavesTheProgramRunning(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/boom", func(http.ResponseWriter, *http.Request) { panic("boom") })
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	var said struct {
		sync.Mutex
		b strings.Builder
	}
	srv := Server(mux, log.New(writerFunc(func(p []byte) (int, error) {
		said.Lock()
		defer said.Unlock()
		return said.b.Write(p)
	}), "", 0))
	go srv.Serve(New(raw, Metrics, nil))
	t.Cleanup(func() { srv.Close() })
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	if resp, err := c.Get("http://" + raw.Addr().String() + "/boom"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != 500 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	resp, err := c.Get("http://" + raw.Addr().String() + "/ok")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("the next request after a panic: %v", err)
	}
	resp.Body.Close()
	said.Lock()
	defer said.Unlock()
	// The panic is logged by panicsafe (function, file and line); net/http's own
	// record, with a goroutine dump and each call's arguments, is not.
	if !strings.Contains(said.b.String(), "http: panic serving") || strings.Contains(said.b.String(), "goroutine ") {
		t.Fatalf("the panic was not logged the panicsafe way: %q", said.b.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// slowServe answers /metrics after a wait the test controls, and anything
// else at once.
func slowServe(t *testing.T) (addr string, ln *Listener, began chan struct{}, release func()) {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	began = make(chan struct{}, 8)
	gate := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	ln = New(raw, Metrics, nil)
	srv := Server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			began <- struct{}{}
			<-gate
		}
		io.WriteString(w, "ok")
	}), nil)
	go srv.Serve(ln)
	t.Cleanup(func() { release(); srv.Close() })
	return raw.Addr().String(), ln, began, release
}

func dialFrom(t *testing.T, a, b int, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, byte(a), byte(b))}, Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// startScrape sends /metrics from 127.0.9.9 and returns once the handler is
// answering it; the result arrives on the channel after release is closed.
func startScrape(t *testing.T, addr string, began chan struct{}) chan bool {
	t.Helper()
	c := dialFrom(t, 9, 9, addr)
	done := make(chan bool, 1)
	go func() {
		c.SetDeadline(time.Now().Add(20 * time.Second))
		io.WriteString(c, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			done <- false
			return
		}
		b, err := io.ReadAll(resp.Body)
		done <- err == nil && string(b) == "ok"
	}()
	select {
	case <-began:
	case <-time.After(10 * time.Second):
		t.Fatal("the scrape never reached the handler")
	}
	return done
}

// A scrape that is being answered is not the connection an address gives up
// for its own newer connections.
func TestAScrapeBeingAnsweredIsNotGivenUpForTheAddressesOwnNewerOnes(t *testing.T) {
	addr, ln, began, release := slowServe(t)
	done := startScrape(t, addr, began)
	for i := 0; i < 16; i++ {
		dialFrom(t, 9, 9, addr)
	}
	waitFor(t, func() bool { return ln.Held() == 16 })
	release()
	if !<-done {
		t.Fatal("the scrape being answered was closed for the address's own newer connections")
	}
}

// A scrape that is being answered is not the connection closed for 300 new
// addresses that each hold one silent connection.
func TestAScrapeBeingAnsweredIsNotClosedForNewAddresses(t *testing.T) {
	addr, ln, began, release := slowServe(t)
	done := startScrape(t, addr, began)
	for i := 0; i < 300; i++ {
		dialFrom(t, 1+i/200, 1+i%200, addr)
	}
	waitFor(t, func() bool { return ln.Held() == 256 })
	release()
	if !<-done {
		t.Fatal("the scrape being answered was closed for new addresses")
	}
}
