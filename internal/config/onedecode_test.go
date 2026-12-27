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
// command then says a file is missing that the start finds. decodeFile is called by decodeChecked (which load and DecodeStrict use), by
// decodeDefaulted (which every reader uses) and by StoresBlocks, which is the shape alone; every other reader calls decodeDefaulted.
func TestOnlyTheOneReaderDecodesAConfigFile(t *testing.T) {
	allowed := []string{"decodeChecked", "decodeDefaulted", "StoresBlocks"}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok {
						if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "decodeFile" && !slices.Contains(allowed, fn.Name.Name) {
							t.Errorf("%s calls decodeFile: read the file with decodeDefaulted, as the start does", fn.Name.Name)
						}
					}
					return true
				})
			}
		}
	}
}
