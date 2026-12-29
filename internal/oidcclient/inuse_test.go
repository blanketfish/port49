package oidcclient

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
)

// A fixed port that is taken stops the sign-in with a plain error: it names
// the port, says another program or sign-in may hold it, and says what to do.
// It never moves to another port, and nothing is sent to the provider.
func TestAPortInUseStopsTheSignIn(t *testing.T) {
	_, as, p := provider(t)
	e, _ := Discover(context.Background(), p)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	_, err = Login(context.Background(), p, e, LoginOptions{Port: port, Browser: func(string) error { return nil }})
	if err == nil {
		t.Fatal("a taken port did not stop the sign-in")
	}
	for _, want := range []string{strconv.Itoa(port), "already in use", "another program", "another person", "oidc_redirect_port", "--oidc-redirect-port"} {
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(want)) {
			t.Errorf("the error lacks %q: %v", want, err)
		}
	}
	if n := len(as.Authorizations()); n != 0 {
		t.Errorf("%d authorizations after a refused port", n)
	}
}
