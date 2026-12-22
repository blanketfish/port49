// Package panicsafe logs a panic's stack as function, file and line, without
// the arguments of each call. debug.Stack and net/http's own recover print
// them, and the length of a password is one. A crash that Go prints itself
// still shows each call's argument words, which are lengths and addresses;
// a review found no path by which a secret's bytes reach them.
package panicsafe

import (
	"fmt"
	"log"
	"net/http"
	"runtime"
	"strings"
)

// Frames is the calling goroutine's stack from the panic on, for the
// deferred function that recovered it: it leaves out Callers, Frames and
// that function.
func Frames() string {
	pcs := make([]uintptr, 64)
	it := runtime.CallersFrames(pcs[:runtime.Callers(3, pcs)])
	var b strings.Builder
	for {
		f, more := it.Next()
		fmt.Fprintf(&b, "%s\n\t%s:%d\n", f.Function, f.File, f.Line)
		if !more {
			return b.String()
		}
	}
}

// Wrap is h with its panics logged to l (the standard logger when nil) by
// Frames, then ended as net/http ends a handler that gives up: the
// connection closes with no answer, so a client never takes a half-written
// reply for a success. The panic's value is logged as it is, as the TACACS+
// connection's is.
func Wrap(h http.Handler, l *log.Logger) http.Handler {
	if l == nil {
		l = log.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v != http.ErrAbortHandler {
					l.Printf("http: panic serving %s: %v\n%s", r.RemoteAddr, v, Frames())
				}
				panic(http.ErrAbortHandler)
			}
		}()
		h.ServeHTTP(w, r)
	})
}
