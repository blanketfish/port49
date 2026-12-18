package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
)

// compressed is each format a log is rotated into, by its first bytes.
var compressed = []struct{ format, start string }{
	{"gzip", "\x1f\x8b"},
	{"zstd", "\x28\xb5\x2f\xfd"},
	{"xz", "\xfd7zXZ\x00"},
	{"bzip2", "BZh"},
	{"lz4", "\x04\x22\x4d\x18"},
	{"zip", "PK\x03\x04"},
}

// logGap is what readLogs could not read of one log.
type logGap struct {
	name      string
	unread    int  // lines that are no record
	noRecords bool // the log gave none at all
}

// keyWarning is the gap as keys status says it: what the report does not
// count may be a device's last login, on an old key.
func (g logGap) keyWarning() string {
	if g.noRecords {
		return logName(g.name) + " holds no port49 log records, so an old key can look free. Check that it is port49d's log."
	}
	lines, they, still := "1 line", "It", "the line"
	if g.unread > 1 {
		lines, they, still = fmt.Sprintf("%d lines", g.unread), "They", "the lines"
	}
	return fmt.Sprintf("%s in %s could not be read. %s may be a device's last login, so an old key can look free. Run "+
		"this again, and if %s still can't be read, check the file.", lines, logName(g.name), they, still)
}

// openLog opens a decision log, `-` for stdin. A compressed one is refused:
// read as lines it holds no record, and a report made without its records
// shows an old key as free. Its first bytes say so, whatever it is called.
func openLog(name string) (rd *bufio.Reader, closeLog func() error, err error) {
	in, closeLog := io.Reader(os.Stdin), func() error { return nil }
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, nil, err
		}
		in, closeLog = f, f.Close
	}
	rd = bufio.NewReaderSize(in, 64*1024)
	start, _ := rd.Peek(6) // fewer in a shorter log, and an error is the next read's too
	for _, c := range compressed {
		if bytes.HasPrefix(start, []byte(c.start)) {
			_ = closeLog()
			return nil, nil, fmt.Errorf("%s is compressed (%s), so port49 cannot read it. Unpack it first, then run "+
				"this again", logName(name), c.format)
		}
	}
	return rd, closeLog, nil
}

// sayNoRecords names a log that gave no record: the report does not show
// that it read the wrong file, or an empty one.
func sayNoRecords(stderr io.Writer, command, name string) {
	fmt.Fprintf(stderr, "%s: %s holds no port49 log records. Check that it is port49d's log\n", command, logName(name))
}

func logName(name string) string {
	if name == "-" {
		return "the log on stdin"
	}
	return name
}
