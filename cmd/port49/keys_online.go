package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/blanketfish/port49/internal/agent"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/printsafe"
)

const keyStatusPath = "/v1/keys/status"

// keysOnline is `port49 keys status` with no log file: it asks the broker how
// far the change to a new key is (decision 83) and prints the tally, the
// devices, JSON or CSV. The broker's words and every name go through
// printsafe; the sentences and reasons go to stderr when stdout is a list.
func keysOnline(form string, stdout, stderr io.Writer) int {
	resp, code := adminCall("port49 keys status", agent.AdminRequest{Method: http.MethodGet, Path: keyStatusPath}, "", stderr)
	if code != 0 {
		fmt.Fprintln(stderr, "port49 keys status: the decision logs hold the same answer: run port49 keys status --help")
		return code
	}
	var st api.KeyStatus
	if json.Unmarshal(resp.Body, &st) != nil {
		fmt.Fprintln(stderr, "port49 keys status: the broker's answer is not a key status; run it again, and look at the "+
			"broker's log if it does it again")
		return 1
	}
	switch form {
	case "json":
		return keyStatusJSON(st, stdout, stderr)
	case "csv":
		keySentences(st, stderr)
		return keyStatusCSV(st, stdout, stderr)
	case "devices":
		keySentences(st, stderr)
		keyStatusDevices(st, stdout, stderr)
		return 0
	}
	keyStatusTally(st, stdout)
	return 0
}

func keyLine(s string) string { return printsafe.Line(s, 300) }

// keySentence is a sentence of the broker's, which may be long: it is cut at 1,500 bytes, not 300.
func keySentence(s string) string { return printsafe.Line(s, 1500) }

func keyStatusJSON(st api.KeyStatus, stdout, stderr io.Writer) int {
	out, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "port49 keys status:", err)
		return 1
	}
	fmt.Fprintln(stdout, escapeControls(string(out)))
	return 0
}

// escapeControls writes each control, format and separator character that the
// encoder left in a string as \u escapes, so no terminal acts on one: DEL,
// the 8-bit controls, a bidi override, and the like. Only a string holds one.
func escapeControls(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) { // the newline is the indent's
			if r > 0xFFFF {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(&b, "\\u%04x\\u%04x", hi, lo)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// encodeJSON writes v as one JSON value with each control, format and separator
// character that a string holds as a \u escape, so that a terminal acts on none
// and a script decodes the value unchanged. indent is the two-space form.
func encodeJSON(w io.Writer, v any, indent bool) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := io.WriteString(w, escapeControls(b.String()))
	return err
}

// csvCell is a cell that a spreadsheet never runs: one that starts with =, +, -,
// @, a tab or a return gets a ' in front.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// keySentences is what each old version's answer says, for the forms whose
// stdout is data: on stderr, so a script reads only the list.
func keySentences(st api.KeyStatus, stderr io.Writer) {
	for _, k := range st.Keys {
		for _, v := range k.Versions {
			for i, w := range v.Why {
				if i == 0 {
					fmt.Fprintf(stderr, "port49 keys status: %s: %s\n", keyLine(k.KeyRef), keySentence(w))
				} else {
					fmt.Fprintf(stderr, "port49 keys status:   %s\n", keySentence(w))
				}
			}
		}
	}
}

// number is n with thousands separators.
func number(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func devicesNoun(n int) string {
	if n == 1 {
		return "1 device"
	}
	return number(n) + " devices"
}

func ago(now, t time.Time) string {
	d := now.Sub(t)
	n := func(v int, unit string) string {
		if v == 1 {
			return "1 " + unit + " ago"
		}
		return fmt.Sprintf("%d %ss ago", v, unit)
	}
	switch {
	case d < time.Minute:
		return "less than a minute ago"
	case d < 2*time.Hour:
		return n(int(d/time.Minute), "minute")
	case d < 48*time.Hour:
		return n(int(d/time.Hour), "hour")
	}
	return n(int(d/(24*time.Hour)), "day")
}

// keyStatusTally prints each key's versions and the answer for its old ones.
func keyStatusTally(st api.KeyStatus, w io.Writer) {
	style := styleOf(w)
	noOld := false
	for i, k := range st.Keys {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s, a TACACS+ key, %s\n", keyLine(k.KeyRef), devicesNoun(k.Devices))
		type row struct{ label, n, note string }
		var rows []row
		oldVersions := 0
		for _, v := range k.Versions {
			note := ""
			if v.LastUsed != nil && v.Devices > 0 {
				note = "last used " + ago(st.At, *v.LastUsed)
			}
			if v.LastDay != "" {
				if note != "" {
					note += ", "
				}
				note += "works until " + keyLine(v.LastDay)
			}
			if v.State == "old" {
				oldVersions++
			}
			rows = append(rows, row{fmt.Sprintf("version %d, %s", v.Version, keyLine(v.State)), number(v.Devices), note})
		}
		if k.Refused > 0 {
			rows = append(rows, row{"refused by port49d", number(k.Refused), ""})
		}
		if k.NotSeen > 0 {
			rows = append(rows, row{"not seen yet", number(k.NotSeen), ""})
		}
		lw, nw := 0, 0
		for _, r := range rows {
			lw, nw = max(lw, len(r.label)), max(nw, len(r.n))
		}
		for _, r := range rows {
			line := fmt.Sprintf("  %-*s  %*s", lw, r.label, nw, r.n)
			if r.note != "" {
				line += "   " + r.note
			}
			fmt.Fprintln(w, line)
		}
		if oldVersions == 0 {
			fmt.Fprintln(w, "No old version.")
			noOld = true
		}
		for _, v := range k.Versions {
			for j, why := range v.Why {
				text := keySentence(why)
				switch {
				case j > 0:
					text = "  " + text
				case v.Answer == "can_go":
					text = style.Green(text)
				case v.Answer != "":
					text = style.Yellow(text)
				}
				fmt.Fprintln(w, text)
			}
		}
	}
	if noOld { // with an old version its sentence carries the problems; without one nothing else would say them
		for _, p := range st.Problems {
			fmt.Fprintln(w, style.Yellow(keySentence(p)))
		}
	}
	if st.TLSDevices > 0 {
		fmt.Fprintf(w, "\n%s use TLS and have no TACACS+ key.\n", devicesNoun(st.TLSDevices))
	}
	if len(st.Devices) > 0 {
		if st.TLSDevices == 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, "To see the devices: port49 keys status --devices")
	}
	if st.InMemory && anyNotSeen(st) {
		if len(st.Servers) > 0 {
			fmt.Fprintf(w, "port49d keeps this in memory and started %s. Its log goes further back: port49 keys status --help\n",
				ago(st.At, st.Servers[0].Started))
		} else {
			fmt.Fprintln(w, "port49d keeps this in memory, and it may have restarted. Its log goes further back: port49 keys status --help")
		}
	}
	if len(st.Keys) == 0 {
		fmt.Fprintln(w, "The policy declares no keys: block, so there is no TACACS+ key to count.")
	}
}

func anyNotSeen(st api.KeyStatus) bool {
	for _, k := range st.Keys {
		if k.NotSeen > 0 {
			return true
		}
	}
	return false
}

// orderedDevices puts what needs a person first: an old version, not in the
// inventory, refused, not seen, then the rest, by name in each group.
func orderedDevices(st api.KeyStatus) []api.KeyDevice {
	rank := map[string]int{"old": 0, "not_in_inventory": 1, "refused": 2, "not_seen": 3}
	ds := append([]api.KeyDevice(nil), st.Devices...)
	sort.SliceStable(ds, func(i, j int) bool {
		ri, ok := rank[ds[i].State]
		if !ok {
			ri = 4
		}
		rj, ok := rank[ds[j].State]
		if !ok {
			rj = 4
		}
		if ri != rj {
			return ri < rj
		}
		if ds[i].Device != ds[j].Device {
			return ds[i].Device < ds[j].Device
		}
		return ds[i].KeyRef < ds[j].KeyRef
	})
	return ds
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// neverSeen begins the reason of a device that has an address nobody has seen it use.
const neverSeen = "port49 has never seen "

const shownNeverSeen = 5

func keyStatusDevices(st api.KeyStatus, stdout, stderr io.Writer) {
	never := 0
	rows := [][]string{{"DEVICE", "KEY", "VERSION", "STATE", "LAST USED", "PORT49D"}}
	for _, d := range orderedDevices(st) {
		ver, last := "-", "-"
		if d.Version != 0 {
			ver = strconv.Itoa(d.Version)
		}
		if d.LastUsed != nil {
			last = d.LastUsed.UTC().Format("2006-01-02 15:04 UTC")
		}
		rows = append(rows, []string{keyLine(d.Device), keyLine(d.KeyRef), ver, keyLine(d.State), last, dash(keyLine(d.Server))})
		if d.Reason == "" {
			continue
		}
		// Addresses that were never seen can be thousands in a fleet with IPv4 and IPv6: five lines here,
		// all of them in --json and --csv.
		if strings.HasPrefix(d.Reason, neverSeen) {
			if never++; never > shownNeverSeen {
				continue
			}
		}
		fmt.Fprintf(stderr, "port49 keys status: %s: %s\n", keyLine(d.Device), keyLine(d.Reason))
	}
	if never > shownNeverSeen {
		fmt.Fprintf(stderr, "port49 keys status: And %d more addresses never seen. --json and --csv have all of them.\n", never-shownNeverSeen)
	}
	width := make([]int, 6)
	for _, r := range rows {
		for i, c := range r {
			width[i] = max(width[i], len([]rune(c)))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		for i, c := range r {
			if i == 2 { // versions are numbers
				b.WriteString(strings.Repeat(" ", width[i]-len([]rune(c))) + c)
			} else if i < 5 {
				b.WriteString(c + strings.Repeat(" ", width[i]-len([]rune(c))))
			} else {
				b.WriteString(c)
			}
			if i < 5 {
				b.WriteString("  ")
			}
		}
		fmt.Fprintln(stdout, strings.TrimRight(b.String(), " "))
	}
}

func keyStatusCSV(st api.KeyStatus, stdout, stderr io.Writer) int {
	w := csv.NewWriter(stdout)
	_ = w.Write([]string{"device", "key_ref", "version", "state", "last_used", "port49d", "reason"})
	for _, d := range orderedDevices(st) {
		ver, last := "", ""
		if d.Version != 0 {
			ver = strconv.Itoa(d.Version)
		}
		if d.LastUsed != nil {
			last = d.LastUsed.UTC().Format(time.RFC3339)
		}
		_ = w.Write([]string{csvCell(keyLine(d.Device)), csvCell(keyLine(d.KeyRef)), ver, csvCell(keyLine(d.State)), last,
			csvCell(keyLine(d.Server)), csvCell(keyLine(d.Reason))})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		fmt.Fprintln(stderr, "port49 keys status:", err)
		return 1
	}
	return 0
}
