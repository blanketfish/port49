package advice

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// tells matches a message that tells someone to restart, and no message that only speaks of a restart ("a
// restart would load it").
var tells = regexp.MustCompile(`\b(and|then|or|instead,|path,|promotion,|time) restart\b|` +
	`\brestart(ing)? (the|this|each|every|port49|%s)`)

// text is the string a concatenation makes, with StoreFirst spelled out and any other operand left out.
func text(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.BinaryExpr:
		return text(e.X) + text(e.Y)
	case *ast.ParenExpr:
		return text(e.X)
	case *ast.BasicLit:
		if s, err := strconv.Unquote(e.Value); err == nil && e.Kind == token.STRING {
			return s
		}
	case *ast.SelectorExpr:
		if e.Sel.Name == "StoreFirst" {
			return StoreFirst
		}
	case *ast.CallExpr:
		if f, ok := e.Fun.(*ast.SelectorExpr); ok && (f.Sel.Name == "Restart" || f.Sel.Name == "restartAdvice") {
			return StoreFirst
		}
	}
	return ""
}

// A restart takes a working server down with its store away, or ends every session with the memory store, so every
// line that asks for one says which.
func TestEveryLineThatAsksForARestartSaysWhatItCosts(t *testing.T) {
	found := 0
	for _, dir := range []string{"port49d", "broker", "issuer", "oidc", "certstatus", "config", "directory", "store", "policy"} {
		err := filepath.WalkDir(filepath.Join("..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				e, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				switch e.(type) {
				case *ast.BinaryExpr, *ast.BasicLit:
				default:
					return true
				}
				s := text(e)
				asks := len(tells.FindAllString(s, -1))
				if asks > 0 {
					found++
					// EndsSessions is for a line about a process whose sessions are always in its memory.
					if !strings.Contains(s, StoreFirst) && !strings.Contains(s, EndsSessions) {
						t.Errorf("%s asks for a restart without advice.Restart, advice.StoreFirst or advice.EndsSessions:\n%s", fset.Position(n.Pos()), s)
					}
				}
				return false // the whole concatenation is judged, not its parts
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found < 12 {
		t.Errorf("only %d such lines found: the pattern has stopped matching", found)
	}
}
