package cmdhelp

import (
	"bytes"
	"errors"
	"flag"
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
		{[]string{"--no\x1b[2Jpe"}, "there is no flag --no?[2Jpe"},
		{[]string{"--ttl"}, "--ttl needs a value after it"},
		{[]string{"---ttl"}, `"---ttl" is not a flag`},
		{[]string{"--ttl", "soon"}, `--ttl can't be "soon": write a length of time, such as 90s, 2m or 24h`},
		{[]string{"--line", "a\"b"}, `--line can't be "a"b": write a whole number`},
		{[]string{"--json=maybe"}, `--json can't be "maybe": write the flag alone, with no value`},
		{[]string{"--key", "x"}, `--key can't be "x": it is not a key`},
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
	if err := fs.Parse([]string{"--policy", "p", "--out", "o", "core", "--json", "edge"}); err != nil {
		t.Fatal(err)
	}
	if got := Missing(fs, "policy", "inventory", "out"); got != "it needs --inventory" {
		t.Error(got)
	}
	if got := Missing(fs, "policy", "out"); got != "" {
		t.Error(got)
	}
	if got := Extra(fs, 1); got != `flags come first: put --json before "core"` {
		t.Error(got)
	}
	if got := Extra(fs, 0); got != `unexpected word "core"` {
		t.Error(got)
	}
	if got := Extra(fs, 2); got != `unexpected word "edge"` {
		t.Error(got)
	}
}
