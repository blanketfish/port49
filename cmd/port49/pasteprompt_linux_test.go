//go:build linux

package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/oidc/oidctest"
	"github.com/blanketfish/port49/internal/oidcclient"
)

// The browser brings the answer while the paste prompt is open. The prompt must end there: what the person types next is
// their security key's PIN, or Enter for another touch, and a prompt still reading would take it (found by a person at a
// real key: the PIN was refused as a web address). On a real pseudo-terminal, with the real prompt, and with a
// half-typed line in it, which must not become the start of the PIN: a wrong PIN costs one of the key's tries.
func TestThePastePromptEndsWhenTheBrowserAnswers(t *testing.T) {
	iss := oidctest.NewIssuer(t)
	iss.AuthServer(t, "port49-cli", "sub-alice", nil)
	p := oidcclient.Provider{Issuer: iss.URL, ClientID: "port49-cli", Scopes: []string{"openid"}, Roots: iss.Roots()}
	e, err := oidcclient.Discover(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	m, s := openPty(t)
	savedIn, savedBrowser := os.Stdin, openBrowser
	t.Cleanup(func() { os.Stdin, openBrowser = savedIn, savedBrowser })
	os.Stdin = s
	openBrowser = func(u string) error {
		go func() {
			time.Sleep(300 * time.Millisecond) // the paste prompt is open
			_, _ = m.Write([]byte("half"))
			time.Sleep(100 * time.Millisecond)
			_ = iss.Browser()(u)
		}()
		return nil
	}
	if _, err := signIn(context.Background(), p, e, "", "", 0, false, "your PIN and a touch", io.Discard); err != nil {
		t.Fatal(err)
	}
	if !echoOn(t, s) {
		t.Error("the sign-in ended with the terminal's echo off")
	}
	got := make(chan string, 1)
	go func() { l, _ := bufio.NewReader(s).ReadString('\n'); got <- l }()
	time.Sleep(200 * time.Millisecond)
	if _, err := m.Write([]byte("typed-next\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case l := <-got:
		if l != "typed-next\n" {
			t.Errorf("the next prompt read %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Error("the next prompt never got the line: the paste prompt still reads the terminal")
		_, _ = m.Write([]byte("\n\n")) // let both readers end
	}
}
