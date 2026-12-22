package panicsafe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// isWrap reports whether e is a call of panicsafe.Wrap.
func isWrap(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "panicsafe" && sel.Sel.Name == "Wrap"
}

// Every HTTP server the product builds hands its requests to a handler that
// panicsafe.Wrap wraps, or net/http logs a panic's stack with its arguments.
// A server added without it fails here.
func TestEveryHTTPServerWrapsItsHandler(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	servers := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch rel {
			case ".git", ".worktrees", "tests", "internal/sot/sottest", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			where := fset.Position(n.Pos()).String()
			switch n := n.(type) {
			case *ast.CompositeLit:
				sel, ok := n.Type.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Server" {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "http" {
					return true
				}
				servers++
				wrapped := false
				for _, el := range n.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Handler" && isWrap(kv.Value) {
							wrapped = true
						}
					}
				}
				if !wrapped {
					t.Errorf("%s: an http.Server whose Handler is not panicsafe.Wrap(...)", where)
				}
			case *ast.AssignStmt:
				// A Handler set after the literal could swap the wrapper out.
				for _, l := range n.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "Handler" {
						t.Errorf("%s: a Handler assigned after the server is built; put panicsafe.Wrap(...) in the literal", where)
					}
				}
			case *ast.ValueSpec:
				// var s http.Server has no literal to check. A *http.Server
				// variable only holds one that a wrapped literal built.
				if sel, ok := n.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Server" {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "http" {
						t.Errorf("%s: an http.Server declared without a literal", where)
					}
				}
			case *ast.CallExpr:
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 {
					if sel, ok := n.Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "Server" {
						if x, ok := sel.X.(*ast.Ident); ok && x.Name == "http" {
							t.Errorf("%s: new(http.Server) has no literal to check", where)
						}
					}
				}
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "http" {
					return true
				}
				arg := -1
				switch sel.Sel.Name {
				case "Serve", "ListenAndServe":
					arg = 1
				case "ServeTLS", "ListenAndServeTLS":
					arg = 3
				}
				if arg < 0 {
					return true
				}
				servers++
				if len(n.Args) <= arg || !isWrap(n.Args[arg]) {
					t.Errorf("%s: http.%s whose handler is not panicsafe.Wrap(...)", where, sel.Sel.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if servers < 9 {
		t.Errorf("found %d http servers, want at least 9: did the walk miss some?", servers)
	}
}
