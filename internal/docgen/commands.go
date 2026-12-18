package docgen

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The command reference is written from the code of the four binaries: the commands each one dispatches,
// the flags each command's flag set registers, and, kept next to the code, a one-line purpose, a usage and
// the exit codes the source states (the commandPurposes, commandUsage and commandExits tables). A command
// without a purpose, or a purpose for no command, fails the build of the page.

const (
	commandsPage = "docs/site/reference/commands.md"
	// LinksPath is the file the mkdocs hook (docs/hooks/links.py) reads: where each full config key and
	// each command is documented. It is written here so the hook never scrapes HTML.
	LinksPath = "docs/hooks/links.json"
)

// CommandFlag is one flag of a command, as its flag set registers it.
type CommandFlag struct{ Name, Type, Default, Usage string }

// Command is one command of one binary.
type Command struct {
	Binary, Name, Purpose, Usage, Notes, Exit string
	Flags                                     []CommandFlag
}

// Anchor is the id of the command's entry on the command reference.
func (c Command) Anchor() string { return strings.ReplaceAll(c.Name, " ", "-") }

// binary says where one binary's commands and flags are read from.
type binary struct {
	Name, Intro string
	// Docs is the file that holds the commandPurposes, commandUsage and commandExits tables.
	Docs string
	// FlagDirs are the packages whose flag sets belong to the binary's commands.
	FlagDirs []string
	// PackageFlags: the binary's flags are registered on the flag package itself, in main.
	PackageFlags bool
	// Names lists the commands the code dispatches, with the binary's own entry first when it has one.
	Names func(root string) ([]string, error)
}

func binaries() []binary {
	return []binary{
		{Name: "port49", Docs: "cmd/port49/commands.go", FlagDirs: []string{"cmd/port49"}, Names: portCommandNames,
			Intro: "The operator's client. `port49 login` starts the agent that holds your session; the commands that mint, " +
				"revoke or ask about you go through it. The policy and inventory commands read files and need no broker. " +
				"A server's own commands are port49d's and port49-broker's."},
		{Name: "port49d", Docs: "internal/port49d/commands.go", FlagDirs: []string{"internal/port49d", "internal/healthcheck"},
			Names: func(root string) ([]string, error) {
				return tableCommandNames(root, "internal/port49d/main.go", "daemonSubcommands", "port49d")
			},
			Intro: "The TACACS+ server. With no subcommand it runs. Each subcommand reads `port49d.yaml` and starts nothing."},
		{Name: "port49-broker", Docs: "internal/port49d/commands.go", FlagDirs: []string{"internal/port49d", "internal/healthcheck"},
			Names: func(root string) ([]string, error) {
				return tableCommandNames(root, "internal/port49d/brokerd.go", "brokerSubcommands", "port49-broker")
			},
			Intro: "The broker, a process of its own on etcd. With no subcommand it runs."},
		{Name: "port49-inventory", Docs: "cmd/port49-inventory/commands.go", FlagDirs: []string{"cmd/port49-inventory", "internal/healthcheck"},
			PackageFlags: true,
			Names: func(string) ([]string, error) {
				return []string{"port49-inventory", "port49-inventory healthcheck"}, nil
			},
			Intro: "The inventory service. With no subcommand it runs."},
	}
}

// flagFuncs names the function whose flag set serves a command, where the flag set's own name is built at
// run time and one function serves several commands.
var flagFuncs = map[string]string{
	"port49 directory forget": "directoryCmd", "port49 directory unlock": "directoryCmd",
	"port49 directory reset-second-factor": "directoryCmd", "port49 directory import": "directoryCmd",
	"port49 platform show": "platformShow", "port49 platform export": "platformShow",
	"port49d init-enrollments": "enrollmentsCmd", "port49d export-enrollments": "enrollmentsCmd",
	"port49-broker init-enrollments": "enrollmentsCmd", "port49-broker export-enrollments": "enrollmentsCmd",
	"port49d init-issuer": "issuerCmd", "port49d rotate-issuer": "issuerCmd",
	"port49-broker init-issuer": "issuerCmd", "port49-broker rotate-issuer": "issuerCmd",
}

// flagSetNames lists the flag sets a command that is two forms in one takes its flags from.
var flagSetNames = map[string][]string{"port49d key": {"key sealing", "key device", "key inventory"}}

// clientCommandsAnchors is where docs/site/reference/client-commands.md says more about a command: the
// exit codes and the output a script reads.
var clientCommandsAnchors = map[string]string{
	"port49 token": "port49-token-json", "port49 login": "exit-codes", "port49 ssh": "exit-codes",
	"port49 hwkey setup": "port49-hwkey", "port49 hwkey status": "port49-hwkey",
	"port49 revoke": "port49-revoke",
}

// Commands lists every command of every binary, in the order the page shows them.
func Commands(root string) ([]Command, error) {
	var out []Command
	for _, b := range binaries() {
		cs, err := binaryCommands(root, b)
		if err != nil {
			return nil, err
		}
		out = append(out, cs...)
	}
	return out, nil
}

func binaryCommands(root string, b binary) ([]Command, error) {
	names, err := b.Names(root)
	if err != nil {
		return nil, err
	}
	purposes, err := stringMap(root, b.Docs, "commandPurposes")
	if err != nil {
		return nil, err
	}
	usages, exits := map[string]string{}, map[string]string{}
	if b.Name != "port49" {
		if usages, err = stringMap(root, b.Docs, "commandUsage"); err != nil {
			return nil, err
		}
	}
	if exits, err = stringMap(root, b.Docs, "commandExits"); err != nil {
		return nil, err
	}
	var portUsage map[string][2]string
	if b.Name == "port49" {
		if portUsage, err = portUsageByCommand(root); err != nil {
			return nil, err
		}
	}
	// A purpose for a command the code does not dispatch, or none for one it does, is the drift this reads for.
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var problems []string
	for k := range purposes {
		full := k
		if b.Name == "port49" {
			full = "port49 " + k
		}
		if !want[full] && strings.HasPrefix(full, b.Name) {
			problems = append(problems, "a purpose for "+full+", which the code does not dispatch")
		}
	}
	sets, err := flagSets(root, b)
	if err != nil {
		return nil, err
	}
	var out []Command
	for _, n := range names {
		key := n
		if b.Name == "port49" {
			key = strings.TrimPrefix(n, "port49 ")
		}
		c := Command{Binary: b.Name, Name: n, Purpose: purposes[key], Exit: exits[key]}
		if c.Purpose == "" {
			problems = append(problems, "no purpose for "+n)
		}
		if b.Name == "port49" {
			c.Usage, c.Notes = portUsage[key][0], portUsage[key][1]
		} else if c.Usage = usages[key]; c.Usage == "" {
			problems = append(problems, "no usage for "+n)
		}
		c.Flags = flagsFor(n, c.Usage, sets)
		out = append(out, c)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("%s: %s", b.Docs, strings.Join(problems, "; "))
	}
	return out, nil
}

// --- the names the code dispatches ---

var wordRE = regexp.MustCompile(`^[a-z][a-z-]*$`)

// portUsageText is the usage constant of cmd/port49/main.go.
func portUsageText(root string) (string, error) {
	f, err := parseFile(filepath.Join(root, "cmd/port49/main.go"))
	if err != nil {
		return "", err
	}
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, s := range g.Specs {
			vs := s.(*ast.ValueSpec)
			if len(vs.Names) == 1 && vs.Names[0].Name == "usage" && len(vs.Values) == 1 {
				if lit, ok := vs.Values[0].(*ast.BasicLit); ok {
					return strconv.Unquote(lit.Value)
				}
			}
		}
	}
	return "", fmt.Errorf("cmd/port49/main.go: no usage constant")
}

// portForms splits the usage text into its forms: a line that starts `  port49 ` begins one, the lines
// under it, indented more, continue it. Each is named by its command words.
type portForm struct {
	name  string
	lines []string
}

func portForms(text string) []portForm {
	var forms []portForm
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, "  port49 "); ok {
			words := strings.Fields(rest)
			name := words[0]
			if len(words) > 1 && wordRE.MatchString(words[1]) {
				name += " " + words[1]
			}
			forms = append(forms, portForm{name: name, lines: []string{strings.TrimPrefix(line, "  ")}})
			continue
		}
		if len(forms) > 0 && strings.HasPrefix(line, "   ") {
			f := &forms[len(forms)-1]
			f.lines = append(f.lines, strings.TrimPrefix(line, "  "))
		}
	}
	return forms
}

func portCommandNames(root string) ([]string, error) {
	text, err := portUsageText(root)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range portForms(text) {
		if !seen[f.name] {
			seen[f.name] = true
			out = append(out, "port49 "+f.name)
		}
	}
	if len(out) < 20 {
		return nil, fmt.Errorf("cmd/port49/main.go: found %d commands in the usage text, want many more", len(out))
	}
	return out, nil
}

// portUsageByCommand is each command's synopsis and notes. The parenthesized lines under a form are the
// notes; the rest is the synopsis. A command with several forms has them all.
func portUsageByCommand(root string) (map[string][2]string, error) {
	text, err := portUsageText(root)
	if err != nil {
		return nil, err
	}
	syn, notes := map[string][]string{}, map[string][]string{}
	for _, f := range portForms(text) {
		var inNote bool
		var note []string
		for _, l := range f.lines {
			if strings.HasPrefix(strings.TrimSpace(l), "(") {
				inNote = true
			}
			if inNote {
				note = append(note, strings.TrimSpace(l))
			} else {
				syn[f.name] = append(syn[f.name], l)
			}
		}
		if len(note) > 0 {
			n := strings.Join(note, " ")
			n = oneLine(strings.TrimSuffix(strings.TrimPrefix(n, "("), ")"))
			if n != "" {
				n = strings.ToUpper(n[:1]) + n[1:]
				if !strings.HasSuffix(n, ".") {
					n += "."
				}
			}
			notes[f.name] = append(notes[f.name], n)
		}
	}
	out := map[string][2]string{}
	for k, v := range syn {
		out[k] = [2]string{strings.Join(v, "\n"), strings.Join(notes[k], "\n\n")}
	}
	return out, nil
}

// tableCommandNames is the keys of the dispatch table varName in file, as `<bin> <key>`, after the
// binary's own entry.
func tableCommandNames(root, file, varName, bin string) ([]string, error) {
	f, err := parseFile(filepath.Join(root, file))
	if err != nil {
		return nil, err
	}
	lit := packageVarLiteral(f, varName)
	if lit == nil {
		return nil, fmt.Errorf("%s: no %s table", file, varName)
	}
	names := []string{}
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.BasicLit); ok {
			s, err := strconv.Unquote(k.Value)
			if err != nil {
				return nil, err
			}
			names = append(names, bin+" "+s)
		}
	}
	sort.Strings(names)
	if len(names) < 4 {
		return nil, fmt.Errorf("%s: found %d subcommands in %s, want more", file, len(names), varName)
	}
	return append([]string{bin}, names...), nil
}

// --- reading Go source ---

func parseFile(path string) (*ast.File, error) {
	return parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments|parser.SkipObjectResolution)
}

func packageVarLiteral(f *ast.File, name string) *ast.CompositeLit {
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.VAR {
			continue
		}
		for _, s := range g.Specs {
			vs := s.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if n.Name == name && i < len(vs.Values) {
					if lit, ok := vs.Values[i].(*ast.CompositeLit); ok {
						return lit
					}
				}
			}
		}
	}
	return nil
}

// stringMap reads the map[string]string literal varName in file.
func stringMap(root, file, varName string) (map[string]string, error) {
	f, err := parseFile(filepath.Join(root, file))
	if err != nil {
		return nil, err
	}
	lit := packageVarLiteral(f, varName)
	if lit == nil {
		return nil, fmt.Errorf("%s: no %s table", file, varName)
	}
	out := map[string]string{}
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			return nil, fmt.Errorf("%s: %s has an entry that is not key: value", file, varName)
		}
		k, kerr := evalLiteral(kv.Key)
		v, verr := evalLiteral(kv.Value)
		if kerr != nil || verr != nil {
			return nil, fmt.Errorf("%s: %s: an entry is not a string literal", file, varName)
		}
		out[k] = v
	}
	return out, nil
}

func evalLiteral(e ast.Expr) (string, error) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			return strconv.Unquote(x.Value)
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			l, lerr := evalLiteral(x.X)
			r, rerr := evalLiteral(x.Y)
			if lerr == nil && rerr == nil {
				return l + r, nil
			}
		}
	case *ast.ParenExpr:
		return evalLiteral(x.X)
	}
	return "", fmt.Errorf("not a string literal")
}

// --- flags ---

// A flag set is one flag.NewFlagSet in one function, with the flags registered on it, in that function
// and in the helpers it passes the set to.
type flagSet struct {
	file, fn, pattern string
	flags             []CommandFlag
}

const (
	nameMark  = "\x00" // a binary's or operation's name, known only when the command runs
	otherMark = "\x01" // anything else not known until the command runs
)

type pkgIndex struct {
	funcs  map[string]*ast.FuncDecl // "name" or "Type.name"
	byName map[string][]*ast.FuncDecl
	decls  []*ast.FuncDecl
	fileOf map[*ast.FuncDecl]string
	// fields is the type of each struct field, by "Struct.field".
	fields map[string]string
}

func indexDirs(root string, dirs []string) (*pkgIndex, error) {
	idx := &pkgIndex{funcs: map[string]*ast.FuncDecl{}, byName: map[string][]*ast.FuncDecl{}, fileOf: map[*ast.FuncDecl]string{},
		fields: map[string]string{}}
	for _, dir := range dirs {
		ents, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			n := e.Name()
			if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
				continue
			}
			f, err := parseFile(filepath.Join(root, dir, n))
			if err != nil {
				return nil, err
			}
			for _, d := range f.Decls {
				if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.TYPE {
					for _, sp := range g.Specs {
						ts := sp.(*ast.TypeSpec)
						if st, ok := ts.Type.(*ast.StructType); ok {
							for _, fl := range st.Fields.List {
								for _, nm := range fl.Names {
									idx.fields[ts.Name.Name+"."+nm.Name] = typeName(fl.Type)
								}
							}
						}
					}
				}
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				key := fd.Name.Name
				if fd.Recv != nil && len(fd.Recv.List) == 1 {
					key = typeName(fd.Recv.List[0].Type) + "." + key
				}
				idx.funcs[key] = fd
				idx.byName[fd.Name.Name] = append(idx.byName[fd.Name.Name], fd)
				idx.decls = append(idx.decls, fd)
				idx.fileOf[fd] = filepath.ToSlash(filepath.Join(dir, n))
			}
		}
	}
	return idx, nil
}

func typeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return typeName(x.X)
	}
	return ""
}

func isFlagSetType(e ast.Expr) bool {
	s, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := s.X.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "FlagSet"
}

func flagSets(root string, b binary) ([]flagSet, error) {
	idx, err := indexDirs(root, b.FlagDirs)
	if err != nil {
		return nil, err
	}
	var out []flagSet
	for _, fd := range idx.decls {
		consts := localConsts(fd)
		vars := map[string]bool{}
		var names []string
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Rhs) != 1 || len(as.Lhs) != 1 {
				return true
			}
			call, ok := as.Rhs[0].(*ast.CallExpr)
			if !ok || !isSel(call.Fun, "flag", "NewFlagSet") || len(call.Args) == 0 {
				return true
			}
			if id, ok := as.Lhs[0].(*ast.Ident); ok {
				vars[id.Name] = true
				names = append(names, evalName(call.Args[0], consts))
			}
			return true
		})
		if len(vars) > 0 {
			fs := flagSet{file: idx.fileOf[fd], fn: fd.Name.Name, pattern: strings.Join(names, "\x02")}
			fs.flags = collectFlags(idx, fd, vars, 0)
			out = append(out, fs)
		} else if b.PackageFlags && fd.Name.Name == "main" {
			fs := flagSet{file: idx.fileOf[fd], fn: "main", pattern: b.Name}
			fs.flags = collectFlags(idx, fd, map[string]bool{"flag": true}, 0)
			out = append(out, fs)
		}
	}
	return out, nil
}

func isSel(e ast.Expr, pkg, name string) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == pkg && s.Sel.Name == name
}

func localConsts(fd *ast.FuncDecl) map[string]string {
	out := map[string]string{}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ds, ok := n.(*ast.DeclStmt)
		if !ok {
			return true
		}
		if g, ok := ds.Decl.(*ast.GenDecl); ok && g.Tok == token.CONST {
			for _, s := range g.Specs {
				vs := s.(*ast.ValueSpec)
				if len(vs.Names) == 1 && len(vs.Values) == 1 {
					if v, err := evalLiteral(vs.Values[0]); err == nil {
						out[vs.Names[0].Name] = v
					}
				}
			}
		}
		return true
	})
	return out
}

// evalString is e as text, with a mark where a part is not known until the command runs.
func evalString(e ast.Expr, consts map[string]string) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if s, err := evalLiteral(x); err == nil {
			return s
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return evalString(x.X, consts) + evalString(x.Y, consts)
		}
	case *ast.ParenExpr:
		return evalString(x.X, consts)
	case *ast.Ident:
		if v, ok := consts[x.Name]; ok {
			return v
		}
		switch x.Name {
		case "proc", "bin", "name":
			return nameMark
		}
	}
	return otherMark
}

func evalName(e ast.Expr, consts map[string]string) string { return evalString(e, consts) }

var flagMethods = map[string]struct {
	typ         string
	name, usage int
}{
	"String": {"string", 0, 2}, "StringVar": {"string", 1, 3},
	"Bool": {"", 0, 2}, "BoolVar": {"", 1, 3},
	"Int": {"number", 0, 2}, "IntVar": {"number", 1, 3}, "Int64": {"number", 0, 2}, "Int64Var": {"number", 1, 3},
	"Uint": {"number", 0, 2}, "Float64": {"number", 0, 2},
	"Duration": {"duration", 0, 2}, "DurationVar": {"duration", 1, 3},
	"Var": {"value", 1, 2}, "Func": {"value", 0, 1}, "BoolFunc": {"", 0, 1},
}

// collectFlags is the flags registered in fd on the flag sets named in vars, and in the helpers fd hands
// one of them to.
func collectFlags(idx *pkgIndex, fd *ast.FuncDecl, vars map[string]bool, depth int) []CommandFlag {
	var out []CommandFlag
	consts := localConsts(fd)
	types := localTypes(fd)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && vars[id.Name] {
				if m, ok := flagMethods[sel.Sel.Name]; ok && len(call.Args) > m.usage {
					nm := evalString(call.Args[m.name], consts)
					if strings.ContainsAny(nm, nameMark+otherMark) || nm == "" {
						return true
					}
					out = append(out, CommandFlag{Name: nm, Type: m.typ, Default: flagDefault(sel.Sel.Name, call.Args, m.name+1),
						Usage: evalString(call.Args[m.usage], consts)})
				}
				return true
			}
		}
		// A helper the flag set is passed to registers more flags on its own parameter.
		if depth >= 3 {
			return true
		}
		for _, a := range call.Args {
			if id, ok := a.(*ast.Ident); ok && vars[id.Name] {
				if callee := resolveCallee(idx, call, types); callee != nil {
					if p := flagParam(callee); p != "" {
						out = append(out, collectFlags(idx, callee, map[string]bool{p: true}, depth+1)...)
					}
				}
			}
		}
		return true
	})
	return out
}

func flagParam(fd *ast.FuncDecl) string {
	for _, f := range fd.Type.Params.List {
		if isFlagSetType(f.Type) && len(f.Names) == 1 {
			return f.Names[0].Name
		}
	}
	return ""
}

// localTypes is the type name of each variable fd declares with `var x T`, `x := T{}` or `x := &T{}`, and
// of its parameters and receiver.
func localTypes(fd *ast.FuncDecl) map[string]string {
	out := map[string]string{}
	add := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, n := range f.Names {
				out[n.Name] = typeName(f.Type)
			}
		}
	}
	add(fd.Recv)
	add(fd.Type.Params)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			if x.Type != nil {
				for _, nm := range x.Names {
					out[nm.Name] = typeName(x.Type)
				}
			}
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE && len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				rhs := x.Rhs[0]
				if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
					rhs = u.X
				}
				if cl, ok := rhs.(*ast.CompositeLit); ok {
					if id, ok := x.Lhs[0].(*ast.Ident); ok {
						out[id.Name] = typeName(cl.Type)
					}
				}
			}
		}
		return true
	})
	return out
}

func resolveCallee(idx *pkgIndex, call *ast.CallExpr, types map[string]string) *ast.FuncDecl {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return idx.funcs[f.Name]
	case *ast.SelectorExpr:
		if id, ok := f.X.(*ast.Ident); ok {
			if t := types[id.Name]; t != "" {
				if fd := idx.funcs[t+"."+f.Sel.Name]; fd != nil {
					return fd
				}
			}
		}
		// x.field.method: the field's type says which method.
		if in, ok := f.X.(*ast.SelectorExpr); ok {
			if id, ok := in.X.(*ast.Ident); ok {
				if ft := idx.fields[types[id.Name]+"."+in.Sel.Name]; ft != "" {
					if fd := idx.funcs[ft+"."+f.Sel.Name]; fd != nil {
						return fd
					}
				}
			}
		}
		if c := idx.byName[f.Sel.Name]; len(c) == 1 {
			return c[0]
		}
	}
	return nil
}

func flagDefault(method string, args []ast.Expr, i int) string {
	if strings.HasSuffix(method, "Var") && method != "Var" {
		i = 2
	}
	if method == "Var" || method == "Func" || method == "BoolFunc" || i >= len(args) {
		return ""
	}
	switch d := args[i].(type) {
	case *ast.BasicLit:
		if d.Kind == token.STRING {
			s, _ := strconv.Unquote(d.Value)
			return s
		}
		if d.Value != "0" {
			return d.Value
		}
	case *ast.Ident:
		if d.Name == "true" {
			return "true"
		}
	}
	return ""
}

// flagsFor is the flags of the command name: those of the flag set it names, or of the function that
// serves it.
func flagsFor(name, usage string, sets []flagSet) []CommandFlag {
	bare := name
	if i := strings.Index(name, " "); i >= 0 {
		bare = name[i+1:]
	}
	var matched []flagSet
	// shared is true when the flag set serves more than one command, so a flag may belong to a sibling.
	shared := false
	for _, fs := range sets {
		for _, p := range strings.Split(fs.pattern, "\x02") {
			if flagSetMatches(p, name, bare, flagSetNames[name]) {
				matched = append(matched, fs)
				shared = shared || strings.ContainsAny(p, nameMark+otherMark)
				break
			}
		}
		if fn := flagFuncs[name]; fn != "" && fs.fn == fn {
			matched = append(matched, fs)
			shared = true
		}
	}
	seen := map[string]bool{}
	var out []CommandFlag
	for _, fs := range matched {
		for _, f := range fs.flags {
			if seen[f.Name] || strings.HasPrefix(f.Usage, "internal:") || strings.HasPrefix(f.Usage, "hidden") {
				continue
			}
			if shared && !regexp.MustCompile(`(^|[\s\[(|])--?`+regexp.QuoteMeta(f.Name)+`\b`).MatchString(usage) {
				continue
			}
			seen[f.Name] = true
			f.Usage = strings.NewReplacer(nameMark, bin(name), otherMark, "").Replace(f.Usage)
			f.Usage = regexp.MustCompile(`\s*\(default\s*\)`).ReplaceAllString(f.Usage, "")
			if strings.TrimSpace(f.Usage) == "path to" {
				f.Usage = "path to the config file"
			}
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func bin(name string) string {
	if i := strings.Index(name, " "); i >= 0 {
		return name[:i]
	}
	return name
}

func flagSetMatches(pattern, name, bare string, alts []string) bool {
	if strings.NewReplacer(nameMark, "", otherMark, "", " ", "").Replace(pattern) == "" {
		return false
	}
	re := ""
	for i, part := range regexp.MustCompile("[\x00\x01]").Split(pattern, -1) {
		if i > 0 {
			re += ".+"
		}
		re += regexp.QuoteMeta(part)
	}
	rx, err := regexp.Compile("^" + re + "$")
	if err != nil {
		return false
	}
	if rx.MatchString(name) {
		return true
	}
	for _, a := range alts {
		if rx.MatchString(a) {
			return true
		}
	}
	// A flag set named without its binary ("store-roles") serves `<binary> store-roles`.
	return pattern == bare
}

// --- the page ---

// CommandsPage is the command reference.
func CommandsPage(cs []Command) string {
	var b strings.Builder
	fmt.Fprintf(&b, "---\ntitle: Command reference\n"+
		"description: Every command of port49, port49d, port49-broker and port49-inventory, with its flags and exit codes.\n---\n\n"+
		"%s\n\n# Command reference\n\n"+
		"Every command of the four programs, written from their code. A command or flag that is not here does not exist.\n"+
		"A script should read a command's exit code, not its text. The exit codes and JSON output of the client\n"+
		"commands are in [Client commands](client-commands.md).\n", Header)
	for _, bn := range binaries() {
		fmt.Fprintf(&b, "\n## %s\n\n%s\n\n| Command | What it does |\n|---|---|\n", bn.Name, bn.Intro)
		for _, c := range cs {
			if c.Binary == bn.Name {
				fmt.Fprintf(&b, "| [`%s`](#%s) | %s |\n", c.Name, c.Anchor(), cell(c.Purpose))
			}
		}
		for _, c := range cs {
			if c.Binary != bn.Name {
				continue
			}
			if c.Name == bn.Name {
				// the program's own entry sits under the program's heading
				fmt.Fprintf(&b, "\n### Running %s {#%s-running}\n\n", c.Name, c.Anchor())
			} else {
				fmt.Fprintf(&b, "\n### %s {#%s}\n\n", c.Name, c.Anchor())
			}
			fmt.Fprintf(&b, "%s\n\n```text\n%s\n```\n", c.Purpose, c.Usage)
			if c.Notes != "" {
				fmt.Fprintf(&b, "\n%s\n", c.Notes)
			}
			if len(c.Flags) > 0 {
				b.WriteString("\n| Flag | Takes | Meaning |\n|---|---|---|\n")
				for _, f := range c.Flags {
					def := ""
					if f.Default != "" {
						def = ". Default: `" + f.Default + "`."
					}
					takes := f.Type
					if takes == "" {
						takes = "nothing"
					}
					dash := "--"
					if len(f.Name) == 1 {
						dash = "-"
					}
					fmt.Fprintf(&b, "| `%s%s` | %s | %s |\n", dash, f.Name, takes, cell(strings.TrimSuffix(f.Usage, ".")+def))
				}
			}
			if c.Exit != "" {
				fmt.Fprintf(&b, "\nExit codes: %s\n", c.Exit)
			}
			if a := clientCommandsAnchors[c.Name]; a != "" {
				fmt.Fprintf(&b, "\nMore on its exit codes and output: [Client commands](client-commands.md#%s).\n", a)
			}
		}
	}
	return b.String()
}

// CommandNames is the full name of every command with a space in it, which is every command but a
// program's own entry.
func CommandNames(cs []Command) []string {
	var out []string
	for _, c := range cs {
		if strings.Contains(c.Name, " ") {
			out = append(out, c.Name)
		}
	}
	return out
}

// --- the link index ---

// LinksJSON is what the mkdocs hook reads (docs/hooks/links.py): for each full config key that is unique
// to one reference page, and has a dot or an underscore so that it is not an everyday word, the page and
// anchor that document it; and for each command, its entry on the command reference. Paths are relative
// to the docs directory.
func LinksJSON(cs []Command) (string, error) {
	rel := func(p string) string { return strings.TrimPrefix(p, "docs/site/") }
	pagesOf := map[string]map[string]bool{}
	anchor := map[string]string{}
	for _, s := range Schemas() {
		for _, k := range Keys(s.Root) {
			if pagesOf[k.Path] == nil {
				pagesOf[k.Path] = map[string]bool{}
			}
			pagesOf[k.Path][s.Page] = true
			anchor[k.Path] = rel(s.Page) + "#" + KeyAnchor(k.Path)
		}
	}
	keys := map[string]string{}
	for k, pages := range pagesOf {
		if len(pages) == 1 && strings.ContainsAny(k, "._") {
			keys[k] = anchor[k]
		}
	}
	cmds := map[string]string{}
	for _, c := range cs {
		if strings.Contains(c.Name, " ") {
			cmds[c.Name] = rel(commandsPage) + "#" + c.Anchor()
		}
	}
	b, err := json.MarshalIndent(map[string]map[string]string{"keys": keys, "commands": cmds}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}
