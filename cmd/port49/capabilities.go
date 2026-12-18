package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/blanketfish/port49/internal/capability"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
)

// devicesCapabilities is `port49 devices capabilities` (spec §9): what each
// inventory device declares it authorizes beside what the decision log shows
// it asked, and each device whose accounting holds commands no authorization
// request accounts for. It reads the log a daemon wrote; it never contacts a
// device, and nobody asserts anything by hand. It exits 1 on a finding a
// cron job should page on, a contradiction between what a device declares and
// what it did: config-commands probably off, or an unauthorized tier in a
// window whose accounting stream is whole. A device never seen in the window
// is a note and exits 0: in a day's window every device nobody logged into
// is one, and a job that pages on them is a job nobody reads (spec §9; plan 5b
// pre-flight I13).
func devicesCapabilities(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 devices capabilities", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	since := fs.Duration("since", 0, "Read only this much of the log, counted back from its newest record, such as 24h. "+
		"Default: all of it.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if code := needsLog(fs, &files, *since); code != 0 {
		return code
	}
	out, errOut, flush := redactOutput(stdout, stderr)
	defer flush()
	stdout, stderr = out, errOut
	p, err := files.load()
	if err != nil {
		fmt.Fprintln(stderr, "port49 devices capabilities:", err)
		return 1
	}
	out.learn(p)
	errOut.learn(p)
	recs, gaps, err := readLogs(fs.Args())
	if err != nil {
		fmt.Fprintln(stderr, "port49 devices capabilities:", err)
		return 1
	}
	unread := 0
	for _, g := range gaps {
		unread += g.unread
		if g.noRecords {
			sayNoRecords(stderr, fs.Name(), g.name)
		}
	}
	// Examples echoed from the log are redacted as port49d redacts a record:
	// the platform's built-in patterns and the policy's own (spec §5.8).
	opt := capability.Options{Redactor: func(name string) []platform.Redaction {
		return append(platform.Redactions(p.WirePlatform(name)), p.Dialect(name).Redact...)
	}}
	if *since > 0 && len(recs) > 0 {
		newest := recs[0].TS
		for _, r := range recs {
			if r.TS.After(newest) {
				newest = r.TS
			}
		}
		opt.From = newest.Add(-*since)
	}
	now := time.Now()
	var devices []capability.Device
	for _, d := range p.Devices() {
		cd := capability.Device{Name: d.Name, Platform: d.Platform, WirePlatform: p.WirePlatform(d.Platform),
			Supports: p.Dialect(d.Platform).Supports, Addresses: d.Addresses}
		cd.Quarantine, _ = p.Quarantined(d.Name, now)
		devices = append(devices, cd)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Name < devices[j].Name })
	rep := capability.Infer(recs, devices, opt)
	fmt.Fprintf(stdout, "window: %s; %s\n", rep.Window(), streamHealth(rep, unread))
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tPLATFORM\tADMISSION\tSUPPORTS\tOBSERVED\t")
	code := 0
	for _, r := range rep.Rows {
		admission, observed := "admitted", strings.Join(r.Observed, ",")
		if observed == "" {
			observed = "—"
		}
		var flags []string
		if r.Device.Quarantine != "" {
			admission = "quarantined"
			flags = append(flags, "✗ "+r.Device.Quarantine)
		}
		warnings := r.Warnings
		if r.Unauthorized > 0 {
			// The reconciliation's warning is the last one: the section
			// below says it, qualified by the stream's health.
			warnings = warnings[:len(warnings)-1]
		}
		for _, w := range warnings {
			flags = append(flags, "⚠ "+w)
			code = 1
		}
		for _, n := range r.Notes {
			flags = append(flags, "note: "+n)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Device.Name, r.Device.Platform, admission,
			strings.Join(r.Device.Supports, ","), observed, strings.Join(flags, "; "))
	}
	tw.Flush()
	for _, r := range rep.Rows {
		if r.Unauthorized == 0 {
			continue
		}
		head := "⚠ UNAUTHORIZED TIER"
		switch {
		case !rep.Qualified():
			head = "? POSSIBLY AN UNAUTHORIZED TIER (the accounting stream has a gap in this window)"
		case unread > 0:
			// A line that did not read may have held the authorization: the
			// finding still pages, as a torn log line is itself worth a look,
			// but says it is possible, not proven (final review minor 7).
			head = fmt.Sprintf("? POSSIBLY AN UNAUTHORIZED TIER (%d log lines did not read as records, and one "+
				"may have held the authorization)", unread)
			code = 1
		default:
			code = 1
		}
		quoted := make([]string, len(r.Examples))
		for i, e := range r.Examples {
			quoted[i] = out.quote(e)
		}
		fmt.Fprintf(stdout, "\n%s — %s\n    %d commands in accounting had no corresponding authorization request\n"+
			"    example: %s\n    accounting on %s in the window: %d unattributed, %d foreign, %d system\n", head,
			r.Device.Name, r.Unauthorized, strings.Join(quoted, ", "), r.Device.Name, r.Unattributed, r.Foreign, r.System)
	}
	return code
}

// streamHealth is the window's accounting stream as the report qualifies
// its findings by it (spec §9, "What silence can and cannot mean").
func streamHealth(rep capability.Report, unread int) string {
	s := "accounting stream: no account_gap in the window"
	if !rep.Qualified() {
		by := map[string]int{}
		for _, g := range rep.Gaps {
			by[g.Stage] += g.Records
		}
		stages := make([]string, 0, len(by))
		for stage := range by {
			stages = append(stages, stage)
		}
		sort.Strings(stages)
		var parts []string
		for _, stage := range stages {
			parts = append(parts, fmt.Sprintf("%s %d", stage, by[stage]))
		}
		s = "accounting stream: records dropped in the window (" + strings.Join(parts, ", ") +
			"), so a reconciliation finding below is possible, not proven"
	}
	if unread > 0 {
		s += fmt.Sprintf("; %d log lines did not read as records and were skipped", unread)
	}
	return s
}

// readLogs reads decision-log files, `-` for stdin, one JSON record a line.
// A line that does not read as a record is counted, never quoted, and so is
// one past maxLogLine: a huge line is not a reason to fail the report with
// the exit code that pages on a finding. A compressed log is an error
// (openLog). gaps is each log that was not read whole, for the caller to say.
func readLogs(names []string) (recs []decision.Record, gaps []logGap, err error) {
	for _, name := range names {
		before, gap := len(recs), logGap{name: name}
		if err := readLog(name, &recs, &gap.unread); err != nil {
			return nil, nil, err
		}
		gap.noRecords = !slices.ContainsFunc(recs[before:], func(r decision.Record) bool { return r.Event != "" })
		if gap.noRecords || gap.unread > 0 {
			gaps = append(gaps, gap)
		}
	}
	return recs, gaps, nil
}

func readLog(name string, recs *[]decision.Record, unread *int) error {
	rd, closeLog, err := openLog(name)
	if err != nil {
		return err
	}
	defer closeLog()
	for {
		line, long, err := nextLine(rd, maxLogLine)
		if long {
			*unread++
		} else if len(bytes.TrimSpace(line)) > 0 {
			var r decision.Record
			if r.UnmarshalJSON(line) != nil {
				*unread++
			} else {
				*recs = append(*recs, r)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s was not read to the end: %w", name, err)
		}
	}
}

// maxLogLine is the longest line readLog parses as a record.
const maxLogLine = 4 << 20

// nextLine is rd's next line without its newline, and long where it ran
// past max bytes, whose bytes are read to the newline and dropped.
func nextLine(rd *bufio.Reader, max int) (line []byte, long bool, err error) {
	for {
		frag, err := rd.ReadSlice('\n')
		if !long && len(line)+len(frag) > max {
			line, long = nil, true
		} else if !long {
			line = append(line, frag...)
		}
		if err != bufio.ErrBufferFull {
			return bytes.TrimSuffix(line, []byte("\n")), long, err
		}
	}
}
