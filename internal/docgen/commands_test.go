package docgen

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/cmdhelp"
)

func commandByName(t *testing.T, cs []Command, name string) Command {
	t.Helper()
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no command %q", name)
	return Command{}
}

func hasFlag(c Command, name string) bool {
	for _, f := range c.Flags {
		if f.Name == name {
			return true
		}
	}
	return false
}

// The flags come from the code's own flag sets: through a literal name, through a helper that registers
// more on the set, through a name built at run time, and through one function that serves several commands.
func TestCommandFlagsAreReadFromTheFlagSets(t *testing.T) {
	cs, err := Commands(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct{ cmd, flag string }{
		{"port49d store-status", "config"},     // bin+" store-status"
		{"port49 login", "oidc"},               // sessionFlags.register
		{"port49 platform show", "policy"},     // adapters.files.register
		{"port49 hwkey status", "json"},        // one function for setup and status
		{"port49d check-config", "as-root"},    // bin+" check-config"
		{"port49-broker healthcheck", "ready"}, // internal/healthcheck
		{"port49d key device", "owner"},        // one word before three commands
		{"port49d export-enrollments", "out"},  // proc+" "+op, through enrollmentsCmd
		{"port49-inventory", "config"},         // the flag package, in main
		{"port49d revoke", "offline"},          // proc+" revoke"
		{"port49 directory reset-second-factor", "all"},
	} {
		if c := commandByName(t, cs, w.cmd); !hasFlag(c, w.flag) {
			t.Errorf("%s: no --%s among %v", w.cmd, w.flag, c.Flags)
		}
	}
	// A shared flag set shows a command only its own flags.
	if c := commandByName(t, cs, "port49 hwkey setup"); hasFlag(c, "json") {
		t.Error("port49 hwkey setup shows --json, which is status's")
	}
	if c := commandByName(t, cs, "port49 directory import-enrollments"); hasFlag(c, "all") {
		t.Error("port49 directory import-enrollments shows --all, which is reset-second-factor's")
	}
	if c := commandByName(t, cs, "port49d init-enrollments"); hasFlag(c, "out") {
		t.Error("port49d init-enrollments shows --out, which is export-enrollments's")
	}
}

func TestEveryCommandHasAPurposeAndAUsage(t *testing.T) {
	cs, err := Commands(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) < 50 {
		t.Fatalf("found %d commands, want many more: the scan is broken", len(cs))
	}
	for _, c := range cs {
		if c.Purpose == "" || c.Usage == "" {
			t.Errorf("%s: purpose %q, usage %q", c.Name, c.Purpose, c.Usage)
		}
		if strings.Contains(c.Purpose+c.Usage, "TODO") {
			t.Errorf("%s: a placeholder is left in it", c.Name)
		}
		for _, f := range c.Flags {
			if f.Type != "" && cmdhelp.Value(c.Usage, f.Name) == "" {
				t.Errorf("%s: --%s takes a %s, and the usage has no word for it", c.Name, f.Name, f.Type)
			}
		}
	}
}

// The link index names every command that has a space in its name, and only the keys that are not an
// everyday word and that one page documents.
func TestTheLinkIndex(t *testing.T) {
	cs, err := Commands(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := LinksJSON(cs)
	if err != nil {
		t.Fatal(err)
	}
	var idx struct{ Keys, Commands map[string]string }
	if err := json.Unmarshal([]byte(raw), &idx); err != nil {
		t.Fatal(err)
	}
	if got := idx.Commands["port49 revoke"]; got != "reference/commands/port49.md#port49-revoke" {
		t.Errorf("port49 revoke -> %q", got)
	}
	// Two commands that differ only in a hyphen lead to two pages.
	for cmd, want := range map[string]string{
		"port49 inventory sync": "reference/commands/port49.md#port49-inventory-sync",
		"port49-inventory sync": "reference/commands/port49-inventory.md#port49-inventory-sync",
	} {
		if got := idx.Commands[cmd]; got != want {
			t.Errorf("%s -> %q, want %q", cmd, got, want)
		}
	}
	if _, ok := idx.Commands["port49d"]; ok {
		t.Error("a bare program name is linked")
	}
	if got := idx.Keys["broker.certificate_status.on_unavailable"]; got != "reference/config/port49d.md#broker-certificate_status-on_unavailable" {
		t.Errorf("the key's link is %q", got)
	}
	for k := range idx.Keys {
		// An extra is named on purpose: module-path is no everyday word.
		linkedOnPurpose := slices.ContainsFunc(Extras(), func(e Extra) bool { return e.label() == k && !e.NoLink })
		if !strings.ContainsAny(k, "._") && !linkedOnPurpose {
			t.Errorf("%q is linked, and is a bare word", k)
		}
	}
}

// Every flag a command's usage text names is a flag its flag set registers, so the hand-written usage cannot
// keep a flag the code dropped or renamed.
func TestEveryUsageFlagIsARealFlag(t *testing.T) {
	cs, err := Commands(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?:^|[\s\[(|])(--?[A-Za-z][A-Za-z0-9-]*)`)
	checked := 0
	for _, c := range cs {
		have := map[string]bool{}
		for _, f := range c.Flags {
			have["-"+f.Name], have["--"+f.Name] = true, true
		}
		for _, m := range re.FindAllStringSubmatch(c.Usage, -1) {
			checked++
			if !have[m[1]] {
				t.Errorf("%s: its usage names %s, which no flag set of it registers", c.Name, m[1])
			}
		}
	}
	if checked < 100 {
		t.Errorf("checked only %d usage flags; the scan is broken", checked)
	}
}

// A reader who copies a command has to know which machine to type it on. Every command has a place
// from the brief's list, the page says it under the description, and every code block has a title.
func TestEveryCommandSaysWhereItRuns(t *testing.T) {
	cs, err := Commands(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	var page string
	for _, bn := range binaries() {
		page += CommandsPage(bn, cs).People
	}
	original := map[string][]PlaceUse{}
	for k, v := range commandPlaces {
		original[k] = v
	}
	t.Cleanup(func() {
		for k := range commandPlaces {
			delete(commandPlaces, k)
		}
		for k, v := range original {
			commandPlaces[k] = v
		}
	})
	for _, c := range cs {
		if len(PlacesOf(c.Name)) == 0 {
			t.Errorf("%s has no place", c.Name)
		}
		anchor := c.Anchor()
		if !strings.Contains(c.Name, " ") {
			anchor += "-running"
		}
		k := strings.Index(page, "{#"+anchor+"}\n")
		if k < 0 {
			t.Fatalf("%s has no entry on the page", c.Name)
		}
		entry := page[k:]
		if j := strings.Index(entry[5:], "\n## "); j >= 0 {
			entry = entry[:j+5]
		}
		desc := strings.SplitN(entry, "\n\n", 3)
		if len(desc) < 3 || !strings.HasPrefix(desc[2], "Run it on: ") {
			t.Errorf("%s: the line under the description is not \"Run it on: ...\"", c.Name)
		}
	}
	for n, line := range strings.Split(page, "\n") {
		if strings.HasPrefix(line, "```") && line != "```" && !strings.Contains(line, ` title="`) {
			t.Errorf("the command pages, line %d: a code block with no title: %s", n+1, line)
		}
	}
	// A command with no place, a place for no command, and a place the brief does not list all fail the page.
	for _, bad := range []map[string][]PlaceUse{
		{"port49 invented": at(onWorkstation)},
		{"port49 version": at(Place{"On my laptop", "my laptop"})},
	} {
		saved := map[string][]PlaceUse{}
		for k, v := range commandPlaces {
			saved[k] = v
		}
		for k, v := range bad {
			commandPlaces[k] = v
		}
		if err := checkPlaces(cs); err == nil {
			t.Errorf("checkPlaces accepted %v", bad)
		}
		for k := range commandPlaces {
			delete(commandPlaces, k)
		}
		for k, v := range saved {
			commandPlaces[k] = v
		}
	}
	delete(commandPlaces, "port49 version")
	if err := checkPlaces(cs); err == nil {
		t.Error("checkPlaces accepted a command with no place")
	}
}
