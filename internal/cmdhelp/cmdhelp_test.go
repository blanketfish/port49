package cmdhelp

import (
	"bytes"
	"flag"
	"strings"
	"testing"
)

func TestValue(t *testing.T) {
	const usage = `x y [--ttl DURATION] [--format tsv|json] (--cert FILE --key FILE | --token-file FILE) [--json]
           [--command "LINE"] --current sha256:HEX [--key-id N] [-v] [--write | --pr [--base B]] --all --dir DIR`
	for name, want := range map[string]string{
		"ttl": "DURATION", "format": "tsv|json", "cert": "FILE", "key": "FILE", "token-file": "FILE", "json": "",
		"command": "LINE", "current": "sha256:HEX", "v": "", "write": "", "pr": "", "base": "B", "all": "", "absent": "",
	} {
		if got := Value(usage, name); got != want {
			t.Errorf("--%s takes %q, want %q", name, got, want)
		}
		if got := Names(usage, name); got != (name != "absent") {
			t.Errorf("the usage names --%s: %v", name, got)
		}
	}
	if Names("x --key-id N", "key") {
		t.Error("--key-id was read as --key")
	}
}

func TestPrint(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.Duration("ttl", 0, "How long.")
	fs.String("format", "tsv", "The shape.")
	fs.String("file", "/home/me/f", "The file. Default: ~/f.")
	fs.Int("pin-fd", 0, "internal: passed by the program itself")
	fs.Bool("batch", false, "Many.")
	var b bytes.Buffer
	Command{Name: "x y", Purpose: "Do a thing.", Usage: "x y [--ttl DURATION] [--format tsv|json] [--file FILE] --batch NAME",
		Notes: "One.\n\nTwo.", Example: "x y --ttl 2m core", Exit: "0 done; 1 not."}.Print(&b, fs)
	want := `x y: Do a thing.

Usage:
  x y [--ttl DURATION] [--format tsv|json] [--file FILE] --batch NAME

Flags:
  --batch
      Many.
  --file FILE
      The file. Default: ~/f.
  --format tsv|json
      The shape. Default: tsv.
  --ttl DURATION
      How long.

One.

Two.

Example:
  x y --ttl 2m core

Exit codes: 0 done; 1 not.

More: ` + Page("x y") + `#x-y
`
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestForms(t *testing.T) {
	names, usage := ByCommand(Forms("x", "usage:\n  x login [--a]\n          [--b]\n  x key show NAME\n  x login --c\n"))
	if strings.Join(names, ",") != "login,key show" {
		t.Errorf("names %q", names)
	}
	if got, want := usage["login"], "x login [--a]\n        [--b]\nx login --c"; got != want {
		t.Errorf("login: %q, want %q", got, want)
	}
}
