//go:build linux

package main

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"
)

// The window closes while a prompt that turned the terminal's echo off is open: the login returns, the process
// exits, and the terminal must have its echo back (review finding 20). On a real pseudo-terminal, with the real
// prompt.
func TestTheTerminalHasItsEchoBackWhenTheWindowClosesDuringAHiddenPrompt(t *testing.T) {
	for name, ask := range map[string]func(io.Writer) error{
		"the fresh-code prompt": func(w io.Writer) error { _, err := readSecret("code: ", w); return err },
	} {
		t.Run(name, func(t *testing.T) {
			m, s := openPty(t)
			ended := make(chan struct{})
			savedIn, savedWin := os.Stdin, touchRetryWindow
			os.Stdin = s
			savedTerm, savedLine, savedSecret := loginStdinIsTerminal, readLine, readSecret
			t.Cleanup(func() {
				// Let the abandoned prompt's goroutine read a line and end, before the terminal is closed.
				_, _ = m.Write([]byte("\n"))
				select {
				case <-ended:
				case <-time.After(3 * time.Second):
				}
				os.Stdin, touchRetryWindow = savedIn, savedWin
				loginStdinIsTerminal, readLine, readSecret = savedTerm, savedLine, savedSecret
			})
			loginStdinIsTerminal = func() bool { return true }
			readLine = func(string, io.Writer) (string, error) { return "", nil } // Enter, at once
			touchRetryWindow = 500 * time.Millisecond
			if !echoOn(t, s) {
				t.Fatal("the terminal starts with its echo off")
			}
			var errb bytes.Buffer
			_, err := withTouchRetries(&errb, func() error { defer close(ended); return ask(io.Discard) }, func() (int, error) { return 0, missed() })
			if err == nil || !bytes.Contains(errb.Bytes(), []byte("too long")) {
				t.Fatalf("the window did not end the login: %v, %q", err, errb.String())
			}
			if !echoOn(t, s) {
				t.Error("the login returns (and the process exits) with the terminal's echo off")
			}
		})
	}
}
