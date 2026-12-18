package lab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The IOS XE whole back-out is a proposal, a row of its own that is observed and never part of L98: it takes port49 off a router
// that took the file in the new order. The end state is no port49 and every login asking the router's own users. The order
// reverses the paste order, with three differences, each for a reason a lockout makes plain:
//   - the enable line comes off before the exec list changes (without the exec list SSH logins arrive at level 1, and with
//     the enable line still asking only port49 they would be stuck there with port49d stopped);
//   - the default login and exec lists are replaced with `local`, not removed, so there is never a moment without one;
//   - `login authentication CONSOLE` goes only after the default login list is `local` (with `aaa new-model` on and neither
//     list in, the console asks for nothing and is open at level 1: G), and `aaa new-model` stays.
//
// Nobody has typed it on a router in this order. Two lines may want another form (`no privilege exec level 7 clear counters`,
// and the long `no aaa accounting` lines): the cell records every line's answer.
type l98XBUnit struct {
	cat   string   // the block it belongs to: see l98XBStopLabels
	lines []string // what is typed
}

// l98XBStopLabels names the stop after each category, in the order the categories come.
var l98XBStopLabels = []struct{ cat, label string }{
	{"cmdauth", "after command authorization is off"},
	{"acct", "after accounting is off"},
	{"enable", "after the enable line is off"},
	{"exec", "after the default exec list is `local`"},
	{"login", "after the default login list is `local`"},
	{"console", "after the console block is off"},
	{"group", "after the group is off"},
	{"servers", "after the servers are off"},
}

var (
	l98XBCmdRank = []*regexp.Regexp{
		regexp.MustCompile(`^aaa authorization commands 15 default `),
		regexp.MustCompile(`^aaa authorization config-commands$`),
		regexp.MustCompile(`^aaa authorization commands 7 default `),
		regexp.MustCompile(`^aaa authorization commands 1 default `),
		regexp.MustCompile(`^privilege exec level \d+ `),
	}
	l98XBCat = []struct {
		re  *regexp.Regexp
		cat string
	}{
		{regexp.MustCompile(`^(aaa authorization commands \d+ default |aaa authorization config-commands$|privilege exec level \d+ )`), "cmdauth"},
		{regexp.MustCompile(`^aaa accounting `), "acct"},
		{regexp.MustCompile(`^aaa authentication enable default `), "enable"},
		{regexp.MustCompile(`^aaa authorization exec default `), "exec"},
		{regexp.MustCompile(`^aaa authentication login default `), "login"},
		{regexp.MustCompile(`^(aaa authentication login CONSOLE |aaa authorization (exec|commands \d+) CONSOLE |line con 0$|aaa authorization console$)`), "console"},
		{regexp.MustCompile(`^aaa group server tacacs\+ `), "group"},
		{regexp.MustCompile(`^tacacs server `), "servers"},
	}
)

// l98IOSXEBackOut derives the whole back-out from the file's own lines and the stops after each block. An error names a line the
// file has that no rule places: a line added to the file shows up here and is not silently left on the router.
func l98IOSXEBackOut(lines []string) ([]string, []l98Stop, error) {
	d, err := l98OrderDFor(lines)
	if err != nil {
		return nil, nil, err
	}
	var units []l98XBUnit
	for _, b := range l98Blocks(d) {
		head := b[0]
		if head == "aaa new-model" || strings.HasPrefix(head, "!") {
			continue // stays
		}
		cat := ""
		for _, c := range l98XBCat {
			if c.re.MatchString(head) {
				cat = c.cat
				break
			}
		}
		if cat == "" {
			return nil, nil, fmt.Errorf("the back-out has no place for the line %q", head)
		}
		var typed []string
		switch {
		case cat == "login" || cat == "exec":
			typed = []string{l98XBLocal(head)}
		case head == "line con 0":
			typed = []string{"line con 0"}
			var kids []string
			for _, ln := range b[1:] {
				if t := strings.TrimSpace(ln); t != "exit" && t != "" {
					kids = append(kids, " no "+t)
				}
			}
			slices.Reverse(kids)
			typed = append(append(typed, kids...), "exit")
		default:
			typed = []string{"no " + head}
		}
		units = append(units, l98XBUnit{cat: cat, lines: typed})
	}
	slices.Reverse(units)
	// The command lists come off in a fixed order: 15, config-commands, 7, 1, then the privilege line.
	rank := func(u l98XBUnit) int {
		if u.cat != "cmdauth" {
			return 0
		}
		head := strings.TrimPrefix(u.lines[0], "no ")
		for i, re := range l98XBCmdRank {
			if re.MatchString(head) {
				return i
			}
		}
		return len(l98XBCmdRank)
	}
	slices.SortStableFunc(units, func(a, b l98XBUnit) int {
		order := func(cat string) int {
			for i, c := range l98XBStopLabels {
				if c.cat == cat {
					return i
				}
			}
			return 99
		}
		if oa, ob := order(a.cat), order(b.cat); oa != ob {
			return oa - ob
		}
		return rank(a) - rank(b)
	})
	// The servers come off in the file's own order (they are independent: nothing names one before the other).
	var first, last = -1, -1
	for i, u := range units {
		if u.cat == "servers" {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	if first >= 0 {
		slices.Reverse(units[first : last+1])
	}
	var out []string
	var stops []l98Stop
	for i, u := range units {
		out = append(out, u.lines...)
		if i+1 == len(units) || units[i+1].cat != u.cat {
			for _, c := range l98XBStopLabels {
				if c.cat == u.cat {
					stops = append(stops, l98Stop{After: len(out), Label: c.label})
				}
			}
		}
	}
	return out, stops, nil
}

// l98XBLocal is a default login or exec list line with its servers replaced by `local`.
func l98XBLocal(head string) string {
	f := strings.Fields(head)
	// "aaa authentication login default group port49 local" -> "aaa authentication login default local"
	return strings.Join(f[:4], " ") + " local"
}

// l98XBStates are the port49d states tried at stop i of the back-out: while the default login list still asks port49d (the
// first four stops) up, stopped and answering ERROR; once it is `local` nothing asks port49d, so up and stopped.
func l98XBStates(i int) []string {
	if i < 4 {
		return []string{"up", "stopped", "error"}
	}
	return []string{"up", "stopped"}
}

// l98XBKept are the lines that stay on the router when the back-out is done, and nothing else may begin like them.
var l98XBKept = []string{"aaa new-model", "aaa authentication login default local", "aaa authorization exec default local"}

// l98XBLines are the lines of a config read back that begin `aaa `, `tacacs ` or `privilege `, or are an indented `login
// authentication` / `authorization` line under a line, a key cut off.
func l98XBLines(raw string) []string {
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimRight(ln, "\r")
		t := strings.TrimSpace(ln)
		child := strings.HasPrefix(ln, " ") && (strings.HasPrefix(t, "login authentication") || strings.HasPrefix(t, "authorization "))
		if !(strings.HasPrefix(ln, "aaa ") || strings.HasPrefix(ln, "tacacs ") || strings.HasPrefix(ln, "privilege ") || child) {
			continue
		}
		if i := strings.Index(t, " key "); i >= 0 {
			t = t[:i] + " key ..."
		}
		out = append(out, t)
	}
	return out
}

// l98XBLeft lists what the back-out left behind: the lines of l98XBLines other than the three that stay and the ones the router
// showed right after `aaa new-model` alone (base).
func l98XBLeft(raw string, base []string) []string {
	var out []string
	for _, t := range l98XBLines(raw) {
		if !slices.Contains(l98XBKept, t) && !slices.Contains(base, t) {
			out = append(out, t)
		}
	}
	return out
}

// l98XBNamesPort49 says whether a config read back still names port49: a server, the group, or a list that names it.
func l98XBNamesPort49(raw string) bool {
	for _, ln := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if strings.HasPrefix(t, "tacacs server ") || strings.HasPrefix(t, "aaa group server tacacs+ ") || (strings.HasPrefix(t, "aaa ") && strings.Contains(t, " group port49")) {
			return true
		}
	}
	return false
}
