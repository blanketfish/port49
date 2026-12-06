package bundle

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/daemon/metrics"
)

// securityKindsInDiff is every kind diff.go can emit with Security set to
// anything but false, read from the source: each Change literal that names a
// Kind and a Security field. A new security kind in diff.go is found here
// with no edit to this test.
func securityKindsInDiff(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "diff.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok {
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					break
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if s, err := strconv.Unquote(lit.Value); err == nil {
						consts[name.Name] = s
					}
				}
			}
		}
		return true
	})
	set := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if id, ok := cl.Type.(*ast.Ident); !ok || id.Name != "Change" {
			return true
		}
		var kind string
		secure := false
		for _, e := range cl.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			switch kv.Key.(*ast.Ident).Name {
			case "Kind":
				if id, ok := kv.Value.(*ast.Ident); ok {
					kind = consts[id.Name]
				}
			case "Security":
				if id, ok := kv.Value.(*ast.Ident); !ok || id.Name != "false" {
					secure = true
				}
			}
		}
		if secure {
			if kind == "" {
				t.Errorf("a Change literal at %s sets Security but its Kind is not a constant of diff.go", fset.Position(cl.Pos()))
			}
			set[kind] = true
		}
		return true
	})
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// zeroStartedKinds is the kind label of every inventory_changes_total series
// a fresh Metrics already holds, at 0.
func zeroStartedKinds(t *testing.T) []string {
	t.Helper()
	reg := prometheus.NewRegistry()
	metrics.New(reg)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, fam := range families {
		if fam.GetName() != "port49_inventory_changes_total" {
			continue
		}
		for _, m := range fam.GetMetric() {
			if len(m.GetLabel()) != 1 || m.GetLabel()[0].GetName() != "kind" {
				t.Fatalf("labels = %v, want kind only", m.GetLabel())
			}
			if v := m.GetCounter().GetValue(); v != 0 {
				t.Errorf("kind %s starts at %v, want 0", m.GetLabel()[0].GetValue(), v)
			}
			out = append(out, m.GetLabel()[0].GetValue())
		}
	}
	sort.Strings(out)
	return out
}

// The inventory_change series metrics creates at 0 are exactly the kinds the
// diff marks Security: a kind missing there reads its first event as no
// change (#87).
func TestZeroStartedSeriesAreTheDiffsSecurityKinds(t *testing.T) {
	want, got := securityKindsInDiff(t), zeroStartedKinds(t)
	if len(want) == 0 {
		t.Fatal("found no security kinds in diff.go")
	}
	if !equalStrings(want, got) {
		t.Fatalf("metrics starts %v at 0; diff.go marks %v Security", got, want)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
