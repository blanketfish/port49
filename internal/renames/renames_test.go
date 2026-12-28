package renames_test

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/renames"
	"github.com/blanketfish/port49/internal/renames/renamestest"
)

type subject struct {
	Name      string `yaml:"name"`
	Principal string `yaml:"principal"`
}

var testEntries = []renames.Entry{
	{Scope: "renames_test.subject", Old: "identity", New: "principal"},
	{Scope: "port49 revoke", Old: "--lift", New: "--undo"},
	{Scope: "port49-broker", Old: "init-issuer", New: "init-issuing-ca"},
}

func TestTheMessageIsOneFormEverywhere(t *testing.T) {
	renamestest.Install(t, testEntries...)
	want := "`identity` is now called `principal`"
	if e, ok := renames.Lookup("renames_test.subject", "identity"); !ok || e.Message() != want {
		t.Fatalf("lookup: %v %q, want %q", ok, e.Message(), want)
	}
	// the same sentence from the yaml, the flag and the command forms
	dec := yaml.NewDecoder(strings.NewReader("name: a\nidentity: x\n"))
	dec.KnownFields(true)
	var s subject
	yerr := renames.YAMLHint(dec.Decode(&s))
	if yerr == nil || yerr.Error() != "line 2: "+want {
		t.Errorf("yaml: %v", yerr)
	}
	fs := flag.NewFlagSet("port49 revoke", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ferr := renames.FlagHint("port49 revoke", fs.Parse([]string{"--lift"}))
	if ferr == nil || ferr.Error() != "`--lift` is now called `--undo`" {
		t.Errorf("flag: %v", ferr)
	}
	if msg, ok := renames.CommandHint("port49-broker", "init-issuer"); !ok || msg != "`init-issuer` is now called `init-issuing-ca`" {
		t.Errorf("command: %q %v", msg, ok)
	}
}

func TestOtherErrorsAndNamesAreLeftAlone(t *testing.T) {
	renamestest.Install(t, testEntries...)
	// an unknown key that is not a renamed one, and the same word in another scope
	dec := yaml.NewDecoder(strings.NewReader("name: a\ncolour: x\n"))
	dec.KnownFields(true)
	var s subject
	err := dec.Decode(&s)
	if got := renames.YAMLHint(err); got != err {
		t.Errorf("a key that was never renamed: %v", got)
	}
	type other struct{ Name string }
	dec = yaml.NewDecoder(strings.NewReader("identity: x\n"))
	dec.KnownFields(true)
	err = dec.Decode(&other{})
	if got := renames.YAMLHint(err); got != err {
		t.Errorf("the same word in another type is changed: %v", got)
	}
	plain := errors.New("not a yaml error")
	if got := renames.YAMLHint(plain); got != plain {
		t.Errorf("a plain error: %v", got)
	}
	if renames.YAMLHint(nil) != nil || renames.FlagHint("port49 revoke", nil) != nil {
		t.Error("nil is not nil")
	}
	fs := flag.NewFlagSet("port49 revoke", flag.ContinueOnError)
	fs.SetOutput(&bytes.Buffer{})
	ferr := fs.Parse([]string{"--colour"})
	if got := renames.FlagHint("port49 revoke", ferr); got != ferr {
		t.Errorf("a flag that was never renamed: %v", got)
	}
	if got := renames.FlagHint("port49 login", fs.Parse([]string{"--lift"})); got.Error() != "flag provided but not defined: -lift" {
		t.Errorf("the flag in another command: %v", got)
	}
	if _, ok := renames.CommandHint("port49-broker", "init-issuing-ca"); ok {
		t.Error("the new name is called old")
	}
}

func TestTheTableStartsEmptyAndTestsRestoreIt(t *testing.T) {
	before := renames.Entries()
	func() {
		restore := renames.SetEntriesForTest(testEntries)
		defer restore()
		if len(renames.Entries()) != len(testEntries) {
			t.Error("the test table is not in force")
		}
	}()
	if len(renames.Entries()) != len(before) {
		t.Error("the table was not restored")
	}
}
