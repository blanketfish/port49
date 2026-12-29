package cmdhelp

import (
	"strings"

	"bytes"
	"errors"
	"flag"
	"github.com/blanketfish/port49/internal/renames"
	"github.com/blanketfish/port49/internal/renames/renamestest"
	"testing"
)

func TestParseSaysWhatIsWrongInTwoLines(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string // "" for a line it takes
	}{
		{[]string{"--ttl", "2m", "core"}, ""},
		{[]string{"--nope"}, "there is no flag --nope"},
		{[]string{"-n"}, "there is no flag -n"},
		{[]string{"--token=x"}, "there is no flag --token"},
		{[]string{"--no\x1b[2Jpe"}, "there is no such flag"},
		{[]string{"--Pw4x"}, "there is no such flag"},
		{[]string{"--abcdefghijklmnopqrstuvwxyz"}, "there is no such flag"}, // 26 letters
		{[]string{"--ttl"}, "--ttl needs a value after it"},
		{[]string{"---ttl"}, "a flag starts with one or two dashes and then its name"},
		{[]string{"--ttl", "soon"}, "--ttl can't take that value: write a length of time, such as 90s, 2m or 24h"},
		{[]string{"--line", "a\"b\n"}, "--line can't take that value: write a whole number"},
		{[]string{"--json=maybe"}, "--json can't take that value: write the flag alone, with no value"},
		{[]string{"--key", "x"}, "--key can't take that value"},
	} {
		var b bytes.Buffer
		fs := flag.NewFlagSet("port49 do", flag.ContinueOnError)
		fs.SetOutput(&b)
		fs.Usage = func() { b.WriteString("the whole help") }
		fs.Duration("ttl", 0, "")
		fs.Int("line", 0, "")
		fs.Bool("json", false, "")
		fs.Func("key", "", func(string) error { return errors.New("it is not a key") })
		err := Parse(fs, c.args)
		want := ""
		if c.want != "" {
			want = "port49 do: " + c.want + "\nRun \"port49 do --help\" for the flags.\n"
		}
		if (err != nil) != (want != "") || b.String() != want {
			t.Errorf("%q: %v\n%s\nwant\n%s", c.args, err, b.String(), want)
		}
		b.Reset()
		if err := Parse(fs, []string{"--help"}); err != flag.ErrHelp || b.String() != "the whole help" {
			t.Errorf("--help: %v %q", err, b.String())
		}
	}
}

func TestExtraAndMissing(t *testing.T) {
	fs := flag.NewFlagSet("port49 do", flag.ContinueOnError)
	for _, n := range []string{"policy", "inventory", "out"} {
		fs.String(n, "", "")
	}
	if got := Missing(fs, "policy", "inventory", "out"); got != "it needs --policy, --inventory and --out" {
		t.Error(got)
	}
	if err := fs.Parse([]string{"--policy", "p", "--out", "o", "core", "--inventory=i", "--nope", "-", ""}); err != nil {
		t.Fatal(err)
	}
	if got := Missing(fs, "policy", "inventory", "out"); got != "it needs --inventory" {
		t.Error(got)
	}
	if got := Missing(fs, "policy", "out"); got != "" {
		t.Error(got)
	}
	for n, want := range []string{
		"it takes flags and no other words",
		"flags come first: put --inventory before the other words",
		"too many words after the flags: it takes 2, and you gave 5", // --nope is no flag of its
		"too many words after the flags: it takes 3, and you gave 5", // a dash alone
		"too many words after the flags: it takes 4, and you gave 5", // an empty word
	} {
		if got := Extra(fs, n); got != want {
			t.Errorf("after %d words: %q, want %q", n, got, want)
		}
	}
}

// A flag that was renamed says its new name, in the form every old name uses, and the help is not shown.
func TestParseNamesTheNewFlagOfARenamedOne(t *testing.T) {
	renamestest.Install(t, renames.Entry{Scope: "port49 do", Old: "--before", New: "--after"})
	var b bytes.Buffer
	fs := flag.NewFlagSet("port49 do", flag.ContinueOnError)
	fs.SetOutput(&b)
	fs.Bool("after", false, "")
	if err := Parse(fs, []string{"--before"}); err == nil {
		t.Fatal("an old flag was taken")
	}
	want := "port49 do: `--before` is now called `--after`\nRun \"port49 do --help\" for the flags.\n"
	if b.String() != want {
		t.Errorf("printed %q, want %q", b.String(), want)
	}
	// the same word in another command is just an unknown flag
	b.Reset()
	fs = flag.NewFlagSet("port49 other", flag.ContinueOnError)
	fs.SetOutput(&b)
	_ = Parse(fs, []string{"--before"})
	if !strings.Contains(b.String(), "there is no flag --before") {
		t.Errorf("another command: %q", b.String())
	}
}
