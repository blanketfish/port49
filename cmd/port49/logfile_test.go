package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// logReaders are the commands that read a decision log, up to the files.
func logReaders(pol, inv string) map[string][]string {
	return map[string][]string{
		"keys status":          {"keys", "status", "--policy", pol, "--inventory", inv},
		"devices capabilities": {"devices", "capabilities", "--policy", pol, "--inventory", inv},
		"policy replay":        {"policy", "replay"},
	}
}

// A compressed log holds records port49 cannot read: a report without them shows an old key as free, so no report is
// made. What a file is called says nothing of what it holds.
func TestACompressedLogIsRefused(t *testing.T) {
	pol, inv, log := keysFiles(t)
	body, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	if _, err := w.Write(body); err != nil || w.Close() != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for format, body := range map[string][]byte{
		"gzip":  zipped.Bytes(),
		"zstd":  []byte("\x28\xb5\x2f\xfd\x04\x00\n\x01"),
		"xz":    []byte("\xfd7zXZ\x00\x00\x04\n\x01"),
		"bzip2": []byte("BZh91AY&SY\x00\n\x01"),
	} {
		path := filepath.Join(dir, format+".log")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		for command, args := range logReaders(pol, inv) {
			files := [][]string{{path}, {log, path}}
			if command == "policy replay" {
				files = files[:1] // it reads one log
			}
			for _, names := range files {
				var out, errOut bytes.Buffer
				code := run(append(append([]string(nil), args...), names...), &out, &errOut)
				want := "port49 " + command + ": " + path + " is compressed (" + format + "), so port49 cannot read it. " +
					"Unpack it first, then run this again\n"
				if code != 1 || out.Len() != 0 || errOut.String() != want {
					t.Errorf("%s %s, %d file(s): exit %d\n%s%s", command, format, len(names), code, out.String(), errOut.String())
				}
			}
		}
	}
	// A whole log named as a compressed one is read.
	named := filepath.Join(dir, "port49d.log.1.gz")
	if err := os.WriteFile(named, body, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run(append(logReaders(pol, inv)["keys status"], named), &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), "rotation not finished: leaf-19") || errOut.Len() != 0 {
		t.Errorf("exit %d\n%s%s", code, out.String(), errOut.String())
	}
}

// A file that gave no record is named: it is the wrong file, or an empty one, and the report would not show it.
func TestALogWithNoRecordsIsNamed(t *testing.T) {
	pol, inv, log := keysFiles(t)
	dir := t.TempDir()
	for what, body := range map[string]string{"empty": "", "blank": "\n\n", "other": "Dec 18 03:00:00 host sshd[1]: hello\n"} {
		path := filepath.Join(dir, what)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		want := path + " holds no port49 log records. Check that it is port49d's log\n"
		for command, args := range logReaders(pol, inv) {
			var out, errOut bytes.Buffer
			run(append(append([]string(nil), args...), path), &out, &errOut)
			if !strings.Contains(errOut.String(), "port49 "+command+": "+want) {
				t.Errorf("%s, %s: %q", command, what, errOut.String())
			}
		}
		var out, errOut bytes.Buffer
		if code := run(append(logReaders(pol, inv)["keys status"], log, path), &out, &errOut); code != 0 ||
			!strings.Contains(errOut.String(), want) || strings.Contains(errOut.String(), log+" holds no") ||
			!strings.Contains(out.String(), "leaf-19") {
			t.Errorf("%s beside a log: exit %d\n%s%s", what, code, out.String(), errOut.String())
		}
	}
}
