package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/blanketfish/port49/internal/printsafe"
	"io"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/cmdhelp"
)

// refreshCmd is `port49 refresh` (spec §12): it asks the agent to
// re-authenticate the session it holds and extend every live session the
// policy in force still grants.
func refreshCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 refresh", flag.ContinueOnError)
	setHelp(fs, stderr)
	socket := agent.SocketPath()
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return noWords(fs)
	}
	ctx, c := context.Background(), agent.NewClient(socket)
	out, err := c.Refresh(ctx, "")
	if err == nil && out.PerLoginMFA != nil {
		// A context was left for want of a proof: say what the first refresh
		// did, prove the one challenge, and refresh once more naming it (the
		// broker takes the proof and paces nothing between the two). A second
		// requirement is printed, never proved in a loop.
		printRefresh(stdout, out)
		if err = prove(ctx, socket, proveFlags(socket), *out.PerLoginMFA, stderr); err == nil {
			if out, err = c.Refresh(ctx, out.PerLoginMFA.Challenge); err == nil && out.PerLoginMFA != nil {
				printRefresh(stdout, out)
				fmt.Fprintf(stderr, "port49 refresh: %s\n", describeMFA(*out.PerLoginMFA))
				return 1
			}
		}
	}
	switch {
	case errors.Is(err, agent.ErrNoAgent):
		fmt.Fprint(stderr, noAgentLine("port49 refresh", socket))
		return 1
	case err != nil:
		fmt.Fprintln(stderr, "port49 refresh:", unprefixed(err))
		return 1
	}
	printRefresh(stdout, out)
	return 0
}

// printRefresh says what a refresh did, one line per device (pre-flight M6):
// extended to when, revoked, past the grace window (log in again there), not
// judged (try again), and whether the device's own session is out of reach.
// A revoked context names no cause: the policy, a revocation mark, or a
// fault the broker revoked it for all answer the same, so the line points at
// both places that say which (final review M-5).
func printRefresh(w io.Writer, r api.RefreshResponse) {
	fmt.Fprintf(w, "refreshed at %s; this login lasts until %s\n", r.AuthTime, r.SessionEndsAt)
	if len(r.Sessions) == 0 {
		fmt.Fprintln(w, "  no live device session to extend")
	}
	printSessions(w, r)
}

// printSessions is one line a device session the refresh looked at.
func printSessions(w io.Writer, r api.RefreshResponse) {
	width := 0
	for _, s := range r.Sessions {
		width = max(width, len(printsafe.Line(s.Device, 256))+len(printsafe.Line(s.Username, 256))+3)
	}
	for _, s := range r.Sessions {
		var what string
		switch s.Outcome {
		case "extended":
			what = "extended with no ceiling"
			if s.SessionExpires != "" {
				what = "extended to " + s.SessionExpires
			}
		case "revoked":
			what = "revoked, not extended (see 'port49 revoke --list' and the refresh record)"
		case "past_grace":
			what = "past the grace window, not resumed: log in again there"
		case "per_login_mfa_required":
			what = "needs a second factor, not extended: 'port49 refresh' asks for it"
		case "per_login_mfa_unavailable":
			what = "needs a second factor this broker cannot verify now, not extended: tell its operator"
		default:
			what = "not extended this time (the policy could not be applied to it): run 'port49 refresh' again"
		}
		if s.Unreached {
			what += ", not reached: the device keeps its own session"
		}
		fmt.Fprintf(w, "  %-*s  %s\n", width, fmt.Sprintf("%s (%s)", printsafe.Line(s.Device, 256), printsafe.Line(s.Username, 256)), what)
	}
}
