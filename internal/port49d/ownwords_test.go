package port49d

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

// joined is the string a concatenation makes, any operand that is no literal left out.
func joined(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.BinaryExpr:
		return joined(e.X) + joined(e.Y)
	case *ast.ParenExpr:
		return joined(e.X)
	case *ast.BasicLit:
		if s, err := strconv.Unquote(e.Value); err == nil && e.Kind == token.STRING {
			return s
		}
	}
	return ""
}

// What port49's own messages quote, a command to run or a key to set, reaches the operator whole: no pattern
// for a device's commands reads it as a secret.
func TestNoMessageOfOursIsRedacted(t *testing.T) {
	seen := 0
	for _, dir := range []string{"port49d", "broker", "issuer", "oidc", "certstatus", "config", "directory", "store", "policy",
		"admission", "bundle", "keyset", "keyring", "pivattest", "inventory", "daemon"} {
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
				switch n.(type) {
				case *ast.ImportSpec, *ast.Field:
					return false // an import, or a struct tag
				case *ast.BinaryExpr, *ast.BasicLit:
				default:
					return true
				}
				s := joined(n.(ast.Expr))
				if !strings.ContainsAny(s, "`\"") {
					return false
				}
				seen++
				var out bytes.Buffer
				if _, err := platform.NewLineRedactor(&out, platform.AllRedactions, &platform.FileSecrets{}).
					Write([]byte(s)); err != nil || out.String() != s {
					t.Errorf("%s prints as\n%s", fset.Position(n.Pos()), out.String())
				}
				return false
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 100 {
		t.Errorf("only %d messages read", seen)
	}
}
