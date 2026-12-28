package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/blanketfish/port49/internal/fence"
)

// This file is spec §10, "One source of several that fails", after a restart: a source that can't be read yet keeps the
// devices of the bundle in force, so that it doesn't hold back the others.

const (
	readsName = "source_reads.json"
	maxReads  = 1 << 20
	// fillFor is how old a source's last good read may be when the service starts, which keeps the devices of an old backup
	// out. It is judged once, at the start. clockSlack is how far in the future that read may be, after the clock was corrected.
	fillFor    = 24 * time.Hour
	clockSlack = 5 * time.Minute
	// unreadAgain is how often the line about such a source is repeated.
	unreadAgain = 24 * time.Hour
)

// sourceReads is source_reads.json: when each source was last read for what is published.
type sourceReads struct {
	Sources map[string]time.Time `json:"sources"`
}

// UnreadSource is a source that a sync has no answer from, whose devices are the ones from before.
type UnreadSource struct {
	Source   string    `json:"source"`
	Devices  int       `json:"devices"`
	LastRead time.Time `json:"last_read"`
	Message  string    `json:"message"`
}

// unread is what the service knows of such a source: why its last read failed, and the line as last said.
type unread struct {
	why    string
	key    string // why without what is another at each try
	said   string
	saidAt time.Time
}

// judgeStart decides, once, from which sources' published devices the service may start. Called under mu.
func (s *Syncer) judgeStart(now time.Time) {
	if s.judged {
		return
	}
	s.startedAt = now
	s.judged, s.lastRead, s.mayFill, s.unread = true, map[string]time.Time{}, map[string]bool{}, map[string]*unread{}
	var kept sourceReads
	raw, err := fence.ReadNoLink(filepath.Join(s.State.Dir, readsName), maxReads, "record of the last reads")
	if err != nil || json.Unmarshal(raw, &kept) != nil {
		return
	}
	// Without the list of held devices, the hour in which everything is held could be over before the source answers.
	changes, err := s.State.readChanges()
	s.noChanges = err != nil || changes.HeldID != "" &&
		!slices.ContainsFunc(changes.Shown, func(l shownList) bool { return l.ID == changes.HeldID })
	for _, name := range s.names() {
		at, ok := kept.Sources[name]
		if !ok || at.IsZero() {
			continue
		}
		s.lastRead[name] = at
		age := now.Sub(at)
		s.mayFill[name] = !s.noChanges && age < fillFor && age >= -clockSlack
	}
}

// fills is whether name's devices may come from prev, the bundle in force, while it can't be read.
func (s *Syncer) fills(name string, prev *Published) bool {
	return !s.dry && prev != nil && len(s.Sources) > 1 && s.mayFill[name] && len(prev.Doc.Sources[name]) > 0
}

// whyAllWait is what a source that can't be read and may not be filled in means for the others. all is a sync that needs
// every source's answer.
func (s *Syncer) whyAllWait(name string, prev *Published, all bool) string {
	if all && s.goesOn[name] {
		return ". A dry run needs an answer from every source, so this one shows nothing. A sync goes on with the sources that answer"
	}
	if all {
		return ". This needs an answer from every source, so nothing was done"
	}
	if len(s.Sources) == 1 {
		return ""
	}
	const wait = ", so changes from the other sources wait for it too, removals included"
	if prev == nil || len(prev.Doc.Sources[name]) == 0 {
		return ". port49 has no device of it yet" + wait
	}
	since := "It isn't known when it was last read"
	if at, ok := s.lastRead[name]; ok {
		since = "Its last good read was more than 24 hours before this start (" + at.UTC().Format(time.RFC3339) + ")"
		switch {
		case s.noChanges:
			since = changesName + " in state_dir is missing or damaged, so port49 doesn't know which changes it held"
		case at.After(s.startedAt):
			since = "Its last good read is in the future (" + at.UTC().Format(time.RFC3339) + "), so check this host's clock"
		}
	}
	n := countOf(len(prev.Doc.Sources[name]))
	return fmt.Sprintf(". %s%s. Logins go on as before. Get %s working again. If it is gone for good, take it out of "+
		"port49-inventory.yaml and restart port49-inventory: that removes its %s from port49, and their logins fail. The service "+
		"refuses that while safety.max_removed_percent is under 100, and so does each port49d with its own limit", since, wait, name, n)
}

// unreadSources is each source whose devices come from the bundle in force, with its line at now.
func (s *Syncer) unreadSources(prev *Published, now time.Time) []UnreadSource {
	var out []UnreadSource
	for _, name := range slices.Sorted(maps.Keys(s.unread)) {
		u := UnreadSource{Source: name, Devices: len(prev.Doc.Sources[name]), LastRead: s.lastRead[name].UTC()}
		until := u.LastRead.Add(fillFor)
		restart := "from " + until.Format(time.RFC3339) + " on, a restart would hold back"
		if !now.Before(until) {
			restart = "a restart would now hold back"
		}
		u.Message = fmt.Sprintf("source %s can't be read (%s), so its %s in port49 are as they were before this start. The last good "+
			"read was at %s, %s ago. A device that was removed in %s since then, such as a stolen one, is still in port49, and other "+
			"changes there have no effect yet. A changed map or filter has none for them either, and the devices port49 left out "+
			"aren't counted. This goes on until %s answers, and the other sources go on as usual. Don't restart port49-inventory "+
			"before that: %s every source until %s can be read", name, s.unread[name].why, countOf(u.Devices),
			u.LastRead.Format(time.RFC3339), ago(now.Sub(u.LastRead)), name, name, restart, name)
		out = append(out, u)
	}
	return out
}

// ago is d in the largest unit that fits.
func ago(d time.Duration) string {
	n, unit := int(d/time.Minute), "minute"
	switch {
	case d >= 48*time.Hour:
		n, unit = int(d/(24*time.Hour)), "day"
	case d >= time.Hour:
		n, unit = int(d/time.Hour), "hour"
	case n < 1:
		return "less than a minute"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// sayUnread says the line of each source in res that can't be read yet: once, when the failure is another, and once a day.
func (s *Syncer) sayUnread(res Result, now time.Time) {
	for _, l := range res.Unread {
		u := s.unread[l.Source]
		if u == nil { // its last answer is in use, which syncLocked says
			continue
		}
		if key := u.key; key != u.said || now.Sub(u.saidAt) >= unreadAgain || now.Before(u.saidAt) {
			u.said, u.saidAt = key, now
			fmt.Fprintf(s.Log, "port49-inventory: %s\n", l.Message)
		}
	}
}

// keepReads writes when each source was last read, once what they gave is published or found unchanged. A source that
// is filled in keeps its old time, and so does one with removals that wait: what was published of it is not what it gave. A write
// that fails fails no sync. Called under mu.
func (s *Syncer) keepReads(waiting []HeldRemoval) {
	kept := sourceReads{Sources: map[string]time.Time{}}
	for _, name := range s.names() {
		if at, ok := s.readAt[name]; ok && !slices.ContainsFunc(waiting, func(r HeldRemoval) bool { return r.Source == name }) {
			s.lastRead[name] = at
		}
		if at, ok := s.lastRead[name]; ok {
			kept.Sources[name] = at.UTC()
		}
	}
	raw, err := json.Marshal(kept)
	if err == nil {
		err = errors.Join(os.MkdirAll(s.State.Dir, 0o700), WriteAtomic(s.State.Dir, readsName, raw, 0o600))
	}
	if err == nil {
		s.readsSaid = false
		return
	}
	if !s.readsSaid { // the error names a temporary file, another one each time
		s.readsSaid = true
		fmt.Fprintf(s.Log, "port49-inventory: state_dir %s: %s; port49-inventory can't save when it last read its sources. Syncs go on. "+
			"If it restarts while one source can't be read, the changes from every source may wait for that one, so mend state_dir\n",
			s.State.Dir, oneLine(err))
	}
}
