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
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/blanketfish/port49/internal/cmdhelp"
)

// The command reference is written from the code of the four binaries: the commands each one dispatches,
// the flags each command's flag set registers, and, kept next to the code, the words its --help prints: a
// one-line purpose, a usage, notes, an example and the exit codes (the commandPurposes, commandUsage,
// commandNotes, commandExamples and commandExits tables). A command without a purpose, a purpose for no
// command, or a flag its usage does not name fails the build of the page.

const (
	// clientOutput is the hand-written end of the client's page: the exit codes and the JSON a script reads.
	// clientOutputFull is the same with every case, for the complete page.
	clientOutput     = "docs/site/_snippets/client-output.md"
	clientOutputFull = "docs/site/_snippets/client-output-full.md"
	// LinksPath is the file the mkdocs hook (docs/hooks/links.py) reads: where each full config key and
	// each command is documented. It is written here so the hook never scrapes HTML.
	LinksPath = "docs/hooks/links.json"
)

// CommandFlag is one flag of a command, as its flag set registers it.
type CommandFlag struct{ Name, Type, Default, Usage string }

// Command is one command of one binary.
type Command struct {
	Binary, Name, Purpose, Usage, Notes, Example, Exit string
	Flags                                              []CommandFlag
}

// Anchor is the id of the command's entry on its program's page.
func (c Command) Anchor() string { return strings.ReplaceAll(c.Name, " ", "-") }

// commandsPage is the page of one program's commands. Each program has its own, so that "port49 inventory sync" and
// "port49-inventory sync" can both have the id port49-inventory-sync.
func commandsPage(binary string) string { return "docs/site/reference/commands/" + binary + ".md" }

// binary says where one binary's commands and flags are read from.
type binary struct {
	Name, Intro string
	// Title is the page's title and its menu entry.
	Title string
	// Docs is the file that holds the binary's tables (commandPurposes and the rest).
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
		{Name: "port49", Title: "Client commands", Docs: "cmd/port49/commands.go", FlagDirs: []string{"cmd/port49", "internal/synccmd"}, Names: portCommandNames,
			Intro: "The operator's client. `port49 login` starts the agent that holds your session; the commands that mint, " +
				"revoke or ask about you go through it. The policy and inventory commands read files and need no broker. " +
				"A server's own commands are port49d's and port49-broker's."},
		{Name: "port49d", Title: "port49d commands", Docs: "internal/port49d/commands.go", FlagDirs: []string{"internal/port49d", "internal/healthcheck"},
			Names: func(root string) ([]string, error) {
				names, err := tableCommandNames(root, "internal/port49d/main.go", "daemonSubcommands", "port49d")
				// key is a word before four commands, each with its own flags.
				if i := slices.Index(names, "port49d inventory"); i >= 0 {
					names = slices.Insert(names, i+1, "port49d inventory compare")
				}
				if i := slices.Index(names, "port49d key"); i >= 0 {
					names = slices.Insert(names, i+1, "port49d key encryption", "port49d key device", "port49d key inventory", "port49d key diagnose",
						"port49d key issuing-ca", "port49d key issuing-ca new", "port49d key issuing-ca stage", "port49d key issuing-ca switch", "port49d key issuing-ca finish")
				}
				return names, err
			},
			Intro: "The TACACS+ server. With no command it runs the server. Its commands do one job on the server's host and exit."},
		{Name: "port49-broker", Title: "port49-broker commands", Docs: "internal/port49d/commands.go", FlagDirs: []string{"internal/port49d", "internal/healthcheck"},
			Names: func(root string) ([]string, error) {
				return tableCommandNames(root, "internal/port49d/brokerd.go", "brokerSubcommands", "port49-broker")
			},
			Intro: "The broker, as a program of its own that keeps its records in etcd. With no command it runs the broker."},
		{Name: "port49-inventory", Title: "port49-inventory commands", Docs: "cmd/port49-inventory/commands.go", FlagDirs: []string{"cmd/port49-inventory", "internal/healthcheck", "internal/synccmd"},
			PackageFlags: true,
			Names: func(string) ([]string, error) {
				return []string{"port49-inventory", "port49-inventory check-config", "port49-inventory healthcheck", "port49-inventory sync"}, nil
			},
			Intro: "The inventory service, an optional program that collects your devices from several sources for every port49d. " +
				"With no command it runs the service."},
	}
}

// flagFuncs names the function whose flag set serves a command, where the flag set's own name is built at
// run time and one function serves several commands.
var flagFuncs = map[string]string{
	"port49 directory forget": "directoryCmd", "port49 directory unlock": "directoryCmd",
	"port49 directory reset-second-factor": "directoryCmd", "port49 directory import-enrollments": "directoryCmd",
	"port49 platform show": "platformShow", "port49 platform export": "platformShow",
	"port49d init-enrollments": "enrollmentsCmd", "port49d export-enrollments": "enrollmentsCmd",
	"port49-broker init-enrollments": "enrollmentsCmd", "port49-broker export-enrollments": "enrollmentsCmd",
	"port49d init-issuing-ca": "issuerCmd", "port49d rotate-issuing-ca": "issuerCmd",
	"port49-broker init-issuing-ca": "issuerCmd", "port49-broker rotate-issuing-ca": "issuerCmd",
}

// unusedFlags is a flag a command accepts and has no use for, so neither its usage nor the page names it:
// workload identity takes workload token's flags, and nothing it asks needs a touch.
var unusedFlags = map[string]string{"port49 workload identity": "touch-key"}

// programDefaults is the defaults a program hands to the commands it shares with another, which the flag's
// registration does not show. internal/port49d's TestThePageHasEachDefault holds the page to --help.
var programDefaults = map[string]map[string]string{
	"port49d":          {"config": "/etc/port49/port49d.yaml", "metrics": "127.0.0.1:9049"},
	"port49-broker":    {"config": "/etc/port49/port49-broker.yaml", "metrics": "127.0.0.1:9050"},
	"port49-inventory": {"config": "/etc/port49-inventory/port49-inventory.yaml"},
}

// clientOutputAnchors is where the end of the client's page (clientOutput) says more about a command: the
// exit codes and the output a script reads.
var clientOutputAnchors = map[string]string{
	"port49 token": "port49-token-json", "port49 login": "exit-codes", "port49 ssh": "exit-codes-ssh",
	"port49 hwkey setup": "exit-codes-hwkey", "port49 hwkey status": "exit-codes-hwkey",
	"port49 revoke": "exit-codes-revoke",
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
	if err := checkPlaces(out); err != nil {
		return nil, err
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
	notes, err := stringMap(root, b.Docs, "commandNotes")
	if err != nil {
		return nil, err
	}
	examples, err := stringMap(root, b.Docs, "commandExamples")
	if err != nil {
		return nil, err
	}
	exits, err := stringMap(root, b.Docs, "commandExits")
	if err != nil {
		return nil, err
	}
	var usages map[string]string
	if b.Name == "port49" {
		text, err := portUsageText(root)
		if err != nil {
			return nil, err
		}
		_, usages = cmdhelp.ByCommand(cmdhelp.Forms("port49", text))
	} else if usages, err = stringMap(root, b.Docs, "commandUsage"); err != nil {
		return nil, err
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
		c := Command{Binary: b.Name, Name: n, Purpose: purposes[key], Usage: usages[key], Notes: notes[key],
			Example: examples[key], Exit: exits[key]}
		if c.Purpose == "" {
			problems = append(problems, "no purpose for "+n)
		}
		if c.Usage == "" {
			problems = append(problems, "no usage for "+n)
		}
		var unnamed []string
		c.Flags, unnamed = flagsFor(n, c.Usage, sets)
		for _, f := range unnamed {
			// The help leaves out a flag the usage does not name, so it would be documented nowhere.
			problems = append(problems, n+" takes "+cmdhelp.Dashed(f)+", which its usage does not name")
		}
		out = append(out, c)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("%s: %s", b.Docs, strings.Join(problems, "; "))
	}
	return out, nil
}

// --- the names the code dispatches ---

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

func portCommandNames(root string) ([]string, error) {
	text, err := portUsageText(root)
	if err != nil {
		return nil, err
	}
	names, _ := cmdhelp.ByCommand(cmdhelp.Forms("port49", text))
	if len(names) < 20 {
		return nil, fmt.Errorf("cmd/port49/main.go: found %d commands in the usage text, want many more", len(names))
	}
	for i, n := range names {
		names[i] = "port49 " + n
	}
	return names, nil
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
// serves it. unnamed is the ones the usage leaves out, though no sibling shares the flag set.
func flagsFor(name, usage string, sets []flagSet) (out []CommandFlag, unnamed []string) {
	bare := name
	if i := strings.Index(name, " "); i >= 0 {
		bare = name[i+1:]
	}
	var matched []flagSet
	// shared is true when the flag set serves more than one command, so a flag may belong to a sibling.
	shared := false
	for _, fs := range sets {
		for _, p := range strings.Split(fs.pattern, "\x02") {
			if flagSetMatches(p, name, bare) {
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
	for _, fs := range matched {
		for _, f := range fs.flags {
			if seen[f.Name] || strings.HasPrefix(f.Usage, "internal:") || strings.HasPrefix(f.Usage, "hidden") {
				continue
			}
			if !cmdhelp.Names(usage, f.Name) {
				if !shared && unusedFlags[name] != f.Name {
					unnamed = append(unnamed, f.Name)
				}
				continue
			}
			seen[f.Name] = true
			f.Usage = strings.NewReplacer(nameMark, bin(name), otherMark, "").Replace(f.Usage)
			if f.Default == "" {
				f.Default = programDefaults[bin(name)][f.Name]
			}
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, unnamed
}

func bin(name string) string {
	if i := strings.Index(name, " "); i >= 0 {
		return name[:i]
	}
	return name
}

func flagSetMatches(pattern, name, bare string) bool {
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
	// A flag set named without its binary ("store-roles") serves `<binary> store-roles`.
	return pattern == bare
}

// --- the page ---

// CommandsPage is the command reference of one program in its two forms. They have the same entries, because each flag and
// each note is something its reader looks up; the complete page of the client has every case of its exit codes and JSON.
func CommandsPage(bn binary, cs []Command) Renders {
	page := commandsPage(bn.Name)
	what := "Every command of " + bn.Name + ", with its flags and exit codes."
	const fromCode = "This page is written from the program's code. A command or flag that is not here does not exist."
	people := fmt.Sprintf("---\ntitle: %s\ndescription: %s\n---\n\n%s\n\n# %s\n\n%s\n", bn.Title, jsonString(what), Header, bn.Title, bn.Intro)
	return Renders{People: people + commandEntries(bn, cs, clientOutput),
		Agents: agentsHead(bn.Title, page, what, bn.Intro+"\n\n"+fromCode) + commandEntries(bn, cs, clientOutputFull)}
}

// commandEntries is a command page from its table of commands on. output is the file that ends the client's page.
func commandEntries(bn binary, cs []Command, output string) string {
	var b strings.Builder
	if bn.Name == "port49" {
		b.WriteString("\nA script should read a command's exit code, not its text: the words are for a person and may change. " +
			"See [Exit codes and JSON](#exit-codes-and-json).\n")
	}
	if bn.Name == "port49-broker" {
		b.WriteString("\nThe two scripts that come with the Helm chart are in the [Helm chart reference](../helm-chart.md#scripts).\n")
	}
	b.WriteString("\n| Command | What it does |\n|---|---|\n")
	for _, c := range cs {
		if c.Binary == bn.Name {
			fmt.Fprintf(&b, "| [`%s`](#%s) | %s |\n", c.Name, cmdhelp.Anchor(c.Name), cell(c.Purpose))
		}
	}
	for _, c := range cs {
		if c.Binary != bn.Name {
			continue
		}
		title := c.Name
		if c.Name == bn.Name {
			title = "Running " + c.Name // the program's own entry
		}
		fmt.Fprintf(&b, "\n## %s {#%s}\n\n", title, cmdhelp.Anchor(c.Name))
		fmt.Fprintf(&b, "%s\n\n%s\n\n```text title=\"Usage\"\n%s\n```\n", c.Purpose, runItOn(c.Name), c.Usage)
		if c.Notes != "" {
			fmt.Fprintf(&b, "\n%s\n", c.Notes)
		}
		if len(c.Flags) > 0 {
			b.WriteString("\n| Flag | Takes | Meaning |\n|---|---|---|\n")
			for _, f := range c.Flags {
				takes := "nothing"
				if f.Type != "" {
					takes = "`" + cmdhelp.Value(c.Usage, f.Name) + "`"
				}
				fmt.Fprintf(&b, "| `%s` | %s | %s |\n", cmdhelp.Dashed(f.Name), cell(takes),
					cell(cmdhelp.Meaning(f.Usage, f.Default)))
			}
		}
		if c.Example != "" {
			fmt.Fprintf(&b, "\nExample:\n\n```sh title=\"%s\"\n%s\n```\n", PlacesOf(c.Name)[0].Place.Title, c.Example)
		}
		if c.Exit != "" {
			fmt.Fprintf(&b, "\nExit codes:\n\n%s", exitList(c.Exit))
		}
		if a := clientOutputAnchors[c.Name]; a != "" {
			fmt.Fprintf(&b, "\nMore on its exit codes and output: [Exit codes and JSON](#%s).\n", a)
		}
	}
	if bn.Name == "port49" {
		fmt.Fprintf(&b, "\n## Exit codes and JSON\n\n--8<-- \"%s\"\n", output)
	}
	return b.String()
}

// exitSplit is where one exit code's meaning ends and the next code begins: a semicolon and a number.
var exitSplit = regexp.MustCompile(`; (\d+ )`)

// exitList is the exit codes of a command, one on each line.
func exitList(exit string) string {
	var b strings.Builder
	for _, item := range strings.Split(exitSplit.ReplaceAllString(exit, ";\n$1"), ";\n") {
		code, meaning, _ := strings.Cut(item, " ")
		if _, err := strconv.Atoi(code); err != nil {
			fmt.Fprintf(&b, "- %s\n", item) // "ssh's own status"
			continue
		}
		fmt.Fprintf(&b, "- `%s`: %s\n", code, meaning)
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
// anchor that document it; and for each command, its entry on its program's page. Paths are relative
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
	// A block, a right or part of a value that a page documents is linked when a code span says its label.
	for _, s := range Schemas() {
		for _, e := range Extras() {
			if e.Page == s.Page && !e.NoLink {
				keys[e.label()] = rel(e.Page) + "#" + KeyAnchor(e.Path)
			}
		}
	}
	cmds := map[string]string{}
	for _, c := range cs {
		if strings.Contains(c.Name, " ") {
			cmds[c.Name] = rel(commandsPage(c.Binary)) + "#" + c.Anchor()
		}
	}
	b, err := json.MarshalIndent(map[string]map[string]string{"keys": keys, "commands": cmds}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}
