// Package cmdhelp prints a command's --help, and reads the usage text the help and the command
// reference (internal/docgen) share, so the two cannot differ on a flag's value or default.
package cmdhelp

import (
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Reference is the address of the command reference. Each program has its own page under it.
const Reference = "https://blanketfish.github.io/port49/latest/reference/commands/"

// Page is the page of the command's program, which a help text ends with.
func Page(name string) string {
	program, _, _ := strings.Cut(name, " ")
	return Reference + program + "/"
}

// width is the longest line the help wraps its words to. A usage or an example is printed as written.
const width = 80

// Command is what a command's help says beside its flags. Name is the command as it is typed, and
// Commands is the commands that start with it.
type Command struct {
	Name, Purpose, Usage, Notes, Example, Exit string
	Commands                                   []Command
}

// Print writes the help of c, whose flags are fs's, to w. A flag the usage does not name is left out:
// it is one the program passes to itself, or a sibling's that shares the flag set.
func (c Command) Print(w io.Writer, fs *flag.FlagSet) {
	var b strings.Builder
	wrap(&b, "", c.Name+": "+c.Purpose)
	b.WriteString("\nUsage:\n")
	for _, l := range strings.Split(c.Usage, "\n") {
		b.WriteString("  " + l + "\n")
	}
	first := true
	fs.VisitAll(func(f *flag.Flag) {
		if !Names(c.Usage, f.Name) {
			return
		}
		if first {
			b.WriteString("\nFlags:\n")
			first = false
		}
		b.WriteString("  " + Dashed(f.Name))
		// The word after a flag that takes nothing is the command's own argument.
		sw, _ := f.Value.(interface{ IsBoolFlag() bool })
		if v := Value(c.Usage, f.Name); v != "" && (sw == nil || !sw.IsBoolFlag()) {
			b.WriteString(" " + v)
		}
		b.WriteString("\n")
		wrap(&b, "      ", Meaning(f.Usage, f.DefValue))
	})
	if len(c.Commands) > 0 {
		b.WriteString("\nCommands:\n")
		List(&b, c.Commands)
		fmt.Fprintf(&b, "\nFor a command's flags and an example, run: %s COMMAND --help\n", c.Name)
	}
	for _, p := range paragraphs(c.Notes) {
		b.WriteString("\n")
		wrap(&b, "", p)
	}
	if c.Example != "" {
		b.WriteString("\nExample:\n")
		for _, l := range strings.Split(c.Example, "\n") {
			b.WriteString("  " + l + "\n")
		}
	}
	if c.Exit != "" {
		b.WriteString("\n")
		wrap(&b, "", "Exit codes: "+c.Exit)
	}
	fmt.Fprintf(&b, "\nMore: %s#%s\n", Page(c.Name), Anchor(c.Name))
	_, _ = io.WriteString(w, b.String())
}

// Anchor is the id of a command's entry on the command reference.
func Anchor(name string) string {
	if !strings.Contains(name, " ") {
		return name + "-running"
	}
	return strings.ReplaceAll(name, " ", "-")
}

// List writes each command and what it is for, one entry each, without the program's name.
func List(w io.Writer, cmds []Command) {
	words := func(c Command) string { _, w, _ := strings.Cut(c.Name, " "); return w }
	longest := 0
	for _, c := range cmds {
		longest = max(longest, len(words(c)))
	}
	var b strings.Builder
	for _, c := range cmds {
		lines := fold(c.Purpose, max(width-longest-4, 30))
		fmt.Fprintf(&b, "  %-*s  %s\n", longest, words(c), lines[0])
		for _, l := range lines[1:] {
			fmt.Fprintf(&b, "  %-*s  %s\n", longest, "", l)
		}
	}
	_, _ = io.WriteString(w, b.String())
}

// Dashed is a flag as it is typed.
func Dashed(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

func flagRE(name, rest string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[\s\[(|])--?` + regexp.QuoteMeta(name) + rest)
}

// Names is whether a usage names the flag.
func Names(usage, name string) bool {
	return flagRE(name, `(?:$|[^A-Za-z0-9-])`).MatchString(usage)
}

// Value is the word a usage puts after the flag, for what it takes: FILE, 9a|9e. It is "" for a flag
// with no word after it, or one the usage does not name.
func Value(usage, name string) string {
	m := flagRE(name, ` ([^\s\[\]()|-][^\s\])]*)`).FindStringSubmatch(usage)
	if m == nil {
		return ""
	}
	return strings.Trim(m[1], `"`)
}

// Meaning is a flag's text with its default after it. A text that says its own default keeps it.
func Meaning(usage, def string) string {
	switch def {
	case "", "false", "0", "0s":
		return usage
	}
	if strings.Contains(usage, "Default: ") {
		return usage
	}
	return usage + " Default: " + def + "."
}

// Form is one form of a command in a usage text: the command's words and the lines that show it.
type Form struct{ Name, Usage string }

var word = regexp.MustCompile(`^[a-z][a-z-]*$`)

// Forms splits the usage text of program into its forms. A line that starts with two spaces and the
// program's name begins one, and the lines under it, indented more, continue it.
func Forms(program, text string) []Form {
	var forms []Form
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, "  "+program+" "); ok {
			words := strings.Fields(rest)
			name := words[0]
			if len(words) > 1 && word.MatchString(words[1]) {
				name += " " + words[1]
			}
			forms = append(forms, Form{Name: name, Usage: line[2:]})
		} else if len(forms) > 0 && strings.HasPrefix(line, "   ") {
			forms[len(forms)-1].Usage += "\n" + line[2:]
		}
	}
	return forms
}

// ByCommand joins the forms of each command, and lists the commands in the order they come.
func ByCommand(forms []Form) (names []string, usage map[string]string) {
	usage = map[string]string{}
	for _, f := range forms {
		if u, ok := usage[f.Name]; ok {
			usage[f.Name] = u + "\n" + f.Usage
			continue
		}
		names, usage[f.Name] = append(names, f.Name), f.Usage
	}
	return names, usage
}

func paragraphs(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n\n")
}

func wrap(b *strings.Builder, indent, text string) {
	for _, l := range fold(text, width-len(indent)) {
		b.WriteString(indent + l + "\n")
	}
}

// fold breaks text into lines of at most n characters, at spaces.
func fold(text string, n int) []string {
	var lines []string
	line := ""
	for _, w := range strings.Fields(text) {
		switch {
		case line == "":
			line = w
		case len(line)+1+len(w) <= n:
			line += " " + w
		default:
			lines, line = append(lines, line), w
		}
	}
	return append(lines, line)
}
