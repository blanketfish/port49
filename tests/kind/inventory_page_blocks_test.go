package kind

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The inventory smoke runs the commands of the First sync page by pieces of their text, and each piece must name
// one block. A page edit that splits a block, repeats a command or rewords one would fail the smoke only in CI, on
// a cluster. This reads the same pieces from the smoke's source and checks them against the pages with no cluster.
func TestEveryInventoryPageCommandNamesOneBlock(t *testing.T) {
	root := filepath.Join("..", "..")
	text := readFile(t, filepath.Join(root, "docs/site/install/devices/netbox-nautobot.md")) +
		readFile(t, filepath.Join(root, "docs/site/operate/devices/start-a-sync.md")) + readFile(t, filepath.Join(root, "docs/site/install/devices/move-from-a-file.md")) +
		readFile(t, filepath.Join(root, "docs/site/troubleshoot/inventory-key.md"))
	blocks, steps := pageBlocks(text), valuesSteps(text)
	if len(blocks) == 0 {
		t.Fatal("the pages have no shell block")
	}
	src, err := parser.ParseFile(token.NewFileSet(), "inventory_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	ast.Inspect(src, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "page" {
			return true
		}
		if sel.Sel.Name == "upgrade" {
			mark, cmd := textOf(call.Args[0]), textOf(call.Args[1])
			if mark == "" || cmd == "" {
				return true // a constant: the way back, checked below
			}
			if _, err := oneStep(steps, mark, cmd); err != nil {
				t.Error(err)
			}
			checked++
			return true
		}
		if sel.Sel.Name != "run" && sel.Sel.Name != "try" {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true // a variable: its text is not here
		}
		want, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, b := range blocks {
			if strings.Contains(b, want) {
				found++
			}
		}
		if found != 1 {
			t.Errorf("the smoke runs the page block with %q, and the pages have %d such blocks, want one", want, found)
		}
		checked++
		return true
	})
	if _, err := oneStep(steps, "sync: []", "rollout status statefulset/t-broker"); err != nil {
		t.Error(err) // the way back
	}
	if checked < 10 {
		t.Fatalf("read only %d commands from the smoke: it no longer runs the page's blocks this way", checked)
	}
}

// textOf is the text of a string literal, or "".
func textOf(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, _ := strconv.Unquote(lit.Value)
	return s
}
