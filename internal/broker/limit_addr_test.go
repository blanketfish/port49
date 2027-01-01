package broker

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// LimitPerAddr: no address holds more than its share, the connection past it
// is closed at once and takes none of the listener's places, and another
// address is taken until the total is reached.
func TestLimitPerAddrHoldsAnAddressToItsShare(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var refused atomic.Int64
	ln := LimitPerAddr(raw, 4, 2, func() { refused.Add(1) })
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func(last byte) net.Conn {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, last)}, Timeout: 5 * time.Second}
		c, err := d.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	closedByServer := func(c net.Conn) bool {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, err := c.Read(make([]byte, 1))
		return err == io.EOF || (err != nil && !isTimeout(err))
	}
	next := func(what string) net.Conn {
		t.Helper()
		select {
		case c := <-accepted:
			return c
		case <-time.After(10 * time.Second):
			t.Fatalf("%s was not accepted", what)
		}
		return nil
	}
	dial(2)
	dial(2)
	s1, s2 := next("the first connection"), next("the second connection")
	// A third from the same address. The listener resets it at once, so the
	// reset can arrive before the dial returns: that is a refusal too.
	d3 := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}, Timeout: 5 * time.Second}
	if a3, err := d3.Dial("tcp", raw.Addr().String()); err == nil {
		t.Cleanup(func() { a3.Close() })
		if !closedByServer(a3) {
			t.Fatal("a third connection from one address was kept")
		}
	} else if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); refused.Load() < 1 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if refused.Load() != 1 {
		t.Fatalf("refused counted %d times, want 1", refused.Load())
	}
	// The refused one took no place: another address fills the total of 4.
	dial(3)
	dial(3)
	next("the first connection of another address")
	next("the second connection of another address")
	// Closing one of the first address's gives it a place back, and the total is full again after.
	s1.Close()
	dial(2)
	next("a connection from the address, after one of its own closed")
	_ = s2
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
