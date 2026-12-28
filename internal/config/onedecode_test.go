package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// A reader of a config file's bytes that decodes it itself drifts from the start: it misses the defaults, and a SIGHUP or a
// command then says a file is missing that the start finds. So a function that decodes YAML (decodeFile, yaml.Unmarshal or
// yaml.NewDecoder) must be one of these, by what it does and not by what it is called. The first group is the one reader (decodeChecked
// for load and the Decode functions, decodeDefaulted for every other reader, StoresBlocks for the shape alone); the second looks at
// the bytes for one refusal and returns no value of the file.
var decoders = []string{"decodeChecked", "decodeDefaulted", "decodeFile", "StoresBlocks"}
var refusalsOnBytes = []string{"staleSeedKeys", "removedAdminSocket", "emptyBlockOf", "emptyMFAKeys"}

// strayDecoders is each function of the files in src that decodes YAML and is in neither list.
func strayDecoders(t *testing.T, src map[string]string) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
	for name, text := range src {
		f, err := parser.ParseFile(fset, name, text, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || slices.Contains(decoders, fn.Name.Name) || slices.Contains(refusalsOnBytes, fn.Name.Name) {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := c.Fun.(type) {
				case *ast.Ident:
					if fun.Name == "decodeFile" {
						out = append(out, fn.Name.Name)
					}
				case *ast.SelectorExpr:
					if id, ok := fun.X.(*ast.Ident); ok && id.Name == "yaml" && (fun.Sel.Name == "Unmarshal" || fun.Sel.Name == "NewDecoder") {
						out = append(out, fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	return out
}

func TestOnlyTheOneReaderDecodesAConfigFile(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	src := map[string]string{}
	for _, e := range entries {
		if n := e.Name(); strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			b, err := os.ReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			src[n] = string(b)
		}
	}
	for _, fn := range strayDecoders(t, src) {
		t.Errorf("%s decodes a config file itself: read it with decodeDefaulted, as the start does", fn)
	}
}

// The guard sees a reader under any name, with any parameter name, that decodes YAML by any of the three ways.
func TestTheGuardOfTheReadersSeesADummyReader(t *testing.T) {
	for name, body := range map[string]string{
		"unmarshal":  `var f fileConfig; _ = yaml.Unmarshal(b, &f)`,
		"decoder":    `var f fileConfig; _ = yaml.NewDecoder(nil).Decode(&f)`,
		"decodeFile": `var f fileConfig; _ = decodeFile(b, &f)`,
	} {
		got := strayDecoders(t, map[string]string{"zz.go": "package config\nfunc ZZOf(b []byte) error {\n" + body + "\nreturn nil\n}\n"})
		if !slices.Equal(got, []string{"ZZOf"}) {
			t.Errorf("%s: the guard finds %v, want ZZOf", name, got)
		}
	}
}
