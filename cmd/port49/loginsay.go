package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/printsafe"
	"github.com/blanketfish/port49/internal/termstyle"
)

// At a terminal `port49 login` says one thing when it is done: who is signed in, until when in the person's
// local time with a clear day, and for how long. Anywhere else it keeps the lines a script reads (the broker,
// the session's end in UTC, the agent's pid and its log).

// humanOut is whether stdout is a person's terminal.
func humanOut(stdout io.Writer) bool { return styleOf(stdout).Terminal }

// signedInSummary is the line a login ends with.
func signedInSummary(st termstyle.Style, principal string, ends, now time.Time) string {
	lead := st.Green(st.Bold("Signed in"))
	if principal != "" {
		lead += " as " + printsafe.Line(principal, 256)
	}
	return fmt.Sprintf("%s until %s (%s)", lead, whenLocal(ends, now), humanDuration(ends.Sub(now)))
}

// whenLocal is t in local time with its day said: "08:49 tomorrow", "23:10 today", "09:05 on Mon 28 Dec".
func whenLocal(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	day := func(x time.Time) time.Time { return time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, x.Location()) }
	switch days := int(day(t).Sub(day(now)).Round(24*time.Hour) / (24 * time.Hour)); days {
	case 0:
		return t.Format("15:04") + " today"
	case 1:
		return t.Format("15:04") + " tomorrow"
	}
	return t.Format("15:04 on Mon 2 Jan")
}

// sayLoggedIn prints the closing line of a login at a terminal, from the agent that now holds the session. The
// principal is the broker's own word for who this is; with none the line still says until when.
func sayLoggedIn(ctx context.Context, sf *sessionFlags, stdout io.Writer) {
	c := agent.NewClient(sf.socket)
	st, err := c.Status(ctx)
	if err != nil {
		return
	}
	ends, err := time.Parse(time.RFC3339, st.SessionEndsAt)
	if err != nil {
		return
	}
	var id api.Identity
	if i, err := c.Identity(ctx); err == nil {
		id = i
	}
	fmt.Fprintln(stdout, signedInSummary(styleOf(stdout), id.Principal, ends, time.Now()))
}

// printLoginRefresh is printRefresh for a login: at a terminal only the devices whose sessions it extended (or
// could not), since the closing line says the rest.
func printLoginRefresh(w io.Writer, r api.RefreshResponse) {
	if humanOut(w) {
		printSessions(w, r)
		return
	}
	printRefresh(w, r)
}
