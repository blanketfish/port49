//go:build lab

package lab

import (
	"fmt"
	"strings"
	"time"
)

// The save check (cells D, F and A1, after the last line): who can run `write memory`, in this order: the pasting session
// (break-glass, expected refused once `commands 15` is in), a port49 user over SSH, and on IOS XE break-glass on the console.
// After each try, a port49 user's session reads `show startup-config | include aaa` and counts the file's AAA lines in it, so
// "saved" means the lines are there. Before each try the startup config must hold none of them, or the try can't be credited:
// when a try left them there, the reader erases the startup config first. The router is destroyed afterwards and never
// reloaded. Observed, never graded; the answer is in the note as a sentence (l98SaveSentence).

// saveRead is one reading of the startup config through the reader's session: how many of the file's AAA lines are in it.
type saveRead struct {
	present int
	absent  bool
	ok      bool
}

func (v *l98Env) saveCheck(pasting *cliConn, o *l98Obs) {
	if v.noSave {
		v.n.fact(o.ID + ": the save check was left out of this run (the comparison for A2).")
		return
	}
	total := len(l98AAALines(v.lines))
	user, ok := l98PortUserFor(v.portLogins)
	if !ok {
		v.n.fact(o.ID + ": the save check found no port49 user left; it was not run.")
		return
	}
	v.portLogins++
	tok, err := v.l.loginToken(user)
	if err != nil {
		v.n.fact(o.ID + ": the save check could not read a port49 token; it was not run.")
		return
	}
	rc, arrival, _, err := v.x.sshOpen(user, tok)
	if err != nil || arrival != "#" {
		if rc != nil {
			rc.Close()
		}
		v.n.fact(o.ID + ": the save check's port49 user did not arrive at the privileged prompt, so it could not read the startup config; it was not run.")
		return
	}
	defer rc.Close()
	_, _ = rc.sendExpect("terminal length 0", 30*time.Second, v.node+"#")

	// A reading counts only if it can be believed (l98SaveReadable); after an error it waits 5 s and reads once more, and
	// then it is "not read".
	read := func() saveRead {
		for try := 0; try < 2; try++ {
			if try > 0 {
				time.Sleep(5 * time.Second)
			}
			mark := v.l.mark()
			from := len(rc.transcript())
			if rc.send("show startup-config | include aaa") != nil {
				return saveRead{}
			}
			said, _, ok := v.waitPrompt(rc, from, 60*time.Second)
			if !ok {
				continue
			}
			time.Sleep(l98Settle)
			denied := l98WithRecords("accepted", v.records(mark)) == "refused"
			p, _, absent := l98SaveShown(said, v.lines)
			if l98SaveReadable(said, p, absent, denied) {
				return saveRead{present: p, absent: absent, ok: true}
			}
		}
		return saveRead{}
	}
	var attempts []l98SaveAttempt
	try := func(who string, do func() (ran, words string, asked bool)) {
		cur := read()
		if cur.ok && cur.present > 0 {
			// An earlier try left the lines in startup-config: erase them, so that this try can be credited.
			v.eraseStartup(rc)
			cur = read()
		}
		ran, words, asked := do()
		after := read()
		if !(cur.ok && after.ok) {
			words = strings.TrimSpace(words + " startup-config could not be read")
		}
		attempts = append(attempts, l98SaveAttempt{Who: who, Ran: ran, Read: cur.ok && after.ok, Before: cur.present, After: after.present,
			Total: total, Asked: asked, Words: words})
	}
	try("the pasting session", func() (string, string, bool) { return v.writeMemory(pasting, pasting.send) })
	try("a port49 user over SSH", func() (string, string, bool) { return v.writeMemory(rc, rc.send) })
	if v.xe && !v.conOff {
		// With the console's own lists off, break-glass is refused on the console while port49d answers: nobody saves from it.
		try("break-glass on the console", func() (string, string, bool) {
			label := o.ID + ", the save check"
			// Through the reader's session: by now port49 refuses `clear line console 0` from the pasting session.
			if !v.resetConsole(label, rc) {
				return "not_tried", "the console could not be reset", false
			}
			s := v.consoleStep(label, breakglassUser, breakglassPassword)
			if s.Result != "in" || v.held == nil {
				return "not_tried", "the console login gave " + s.Result, false
			}
			return v.writeMemory(v.held.cliConn, v.held.send)
		})
	}
	o.Save = attempts
	// Its own fact too: a cell that does not pass loses its words, and the save result must not be lost with them.
	v.n.fact(o.ID + ", the save check: " + l98SaveSentence(attempts))
}

// writeMemory types `write memory` and says how it went: "refused" (command authorization or the router said no), "ran", or
// "no_prompt". When the router asks something a person would have to answer, it says what and answers it with Enter once.
func (v *l98Env) writeMemory(c *cliConn, send func(string) error) (ran, words string, asked bool) {
	if c == nil {
		return "not_tried", "no session", false
	}
	mark := v.l.mark()
	from := len(c.transcript())
	if send("write memory") != nil {
		return "no_prompt", "", false
	}
	said, _, ok := v.waitPrompt(c, from, 90*time.Second)
	if !ok {
		tail := v.n.mask(c.transcript()[from:])
		if strings.Contains(tail, "[confirm]") || strings.Contains(tail, "]?") {
			asked, words = true, oneLineWords(l96LastLine(tail))
			if send("") != nil {
				return "no_prompt", words, asked
			}
			if said, _, ok = v.waitPrompt(c, from, 90*time.Second); !ok {
				return "no_prompt", words, asked
			}
		} else {
			return "no_prompt", oneLineWords(tail), false
		}
	}
	time.Sleep(l98Settle)
	if l98WithRecords(l98Classify(said), v.records(mark)) == "refused" {
		return "refused", oneLineWords(said), asked
	}
	return "ran", oneLineWords(said), asked
}

// eraseStartup erases the startup config through the reader's session, answering the confirmation with Enter.
func (v *l98Env) eraseStartup(rc *cliConn) {
	for _, cmd := range l98EraseCommands(v.xe) {
		from := len(rc.transcript())
		if rc.send(cmd) != nil {
			return
		}
		out, err := rc.expectFrom(from, 30*time.Second, "[confirm]", v.node+"#")
		if err == nil && strings.Contains(out, "[confirm]") && rc.send("") == nil {
			out, err = rc.expectFrom(from, 60*time.Second, v.node+"#")
		}
		words := v.n.mask(rc.transcript()[from:])
		took := err == nil && l98EraseTook(words)
		// The switch's words, once per command and answer: which command it takes is a finding, not an assumption.
		if note := fmt.Sprintf("save check, `%s` %s; the device's words: %s", cmd, l98EraseOutcome(err != nil, !l98EraseTook(words)), oneLineWords(words)); !v.eraseNoted[note] {
			if v.eraseNoted == nil {
				v.eraseNoted = map[string]bool{}
			}
			v.eraseNoted[note] = true
			v.n.fact(note)
		}
		_ = out
		if took {
			return
		}
	}
}
