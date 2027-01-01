package port49d

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// startWriters is each function that writes a start's lines: how many statements in it write one, and what
// check-config does with them. "shared" is a line offlineLines gets from the same function or the same text. A
// line shared by construction (policyLines, configWarnings, noLoginWarning, platformWarnings, brokerWarnings, coverLines,
// tlsWarnings) has no row.
var startWriters = map[string]struct {
	lines int
	why   string
}{
	"announce":                         {2, "shared"},
	"announceBroker":                   {2, "shared"},
	"announceServiceAccountIdentities": {1, "shared"},
	"announceWorkloadIdentities":       {1, "shared"},
	"reportAdmins":                     {1, "shared"},
	"reportFailClosed":                 {3, "shared"},
	"sayPolicy":                        {1, "shared, through policyLines"},
	"sayUnmappedGroups":                {2, "shared"},
	"sayUnserved":                      {2, "shared"},
	"loadCABundle":                     {2, "shared when no client is sent it; left out when it is sent, which is no fault"},
	"openOIDC":                         {3, "shared"},
	"tlsListener.sayExpired":           {1, "shared, through tlsWarnings"},
	"tlsListener.sayUnidentifiable":    {1, "shared, through unidentifiableLine"},
	"announceDirectory": {11, "sayUnmappedGroups is shared; the rest says the directory settings back, and standing " +
		"advice about them"},
	"announceIdentity": {9, "left out: the identity settings said back, and standing advice about them"},
	"announceTransports": {3, "sayUnserved is shared; left out: what the listeners opened, and RFC 9887's advice on " +
		"running two"},
	"tlsListener.apply": {5, "sayExpired and sayUnidentifiable are shared; the rest says what was loaded"},
	"preflight":         {6, "shared"},
	"buildBrokerFrom": {14, "shared: the certificate warnings, the CA bundle, the mapped identities, the second factor, " +
		"the admin touch, the roots file and the x509 notice of require_hardware_key_touch; left out: the directory's and the identity's settings, the issuing CA " +
		"(a \"not checked\" line) and net/http's log"},
	"runOnce": {41, "the cap taken down to the open-file limit is said by check-config as capWarning, under the shipped unit's limit, " +
		"because it cannot read the service's own; left out: what needs the store (the report of key use and the marks of a kind nobody knows among it), a port, the open-file limit or the last run, and the settings " +
		"said back; coverLines is shared"},
	"runBroker": {44, "as runOnce"},
}

// saidIn counts the calls in fn that write a line: one given stderr or a writer, or to a say or announce
// function.
func saidIn(fn *ast.FuncDecl) int {
	n := 0
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := ""
		switch f := call.Fun.(type) {
		case *ast.Ident:
			name = f.Name
		case *ast.SelectorExpr:
			name = f.Sel.Name
		}
		said := strings.HasPrefix(name, "say") || strings.HasPrefix(name, "announce") || strings.HasSuffix(name, "Say")
		for _, a := range call.Args {
			if id, ok := a.(*ast.Ident); ok && slices.Contains([]string{"stderr", "w", "idOut"}, id.Name) {
				said = said || name != "RedactQuoted"
			}
		}
		if said {
			n++
		}
		return true
	})
	return n
}

func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil {
		return fn.Name.Name
	}
	t := fn.Recv.List[0].Type
	if p, ok := t.(*ast.StarExpr); ok {
		t = p.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// Someone who adds a line to a start has to decide what check-config does with it.
func TestEveryStartLineIsJudgedForCheckConfig(t *testing.T) {
	pkgs, err := parser.ParseDir(token.NewFileSet(), ".", //nolint:staticcheck // one package, no build tags to resolve
		func(f fs.FileInfo) bool { return !strings.HasSuffix(f.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range pkgs["port49d"].Files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name := funcName(fn)
			want, ok := startWriters[name]
			if !ok {
				continue
			}
			found[name] = true
			if got := saidIn(fn); got != want.lines {
				t.Errorf("%s now writes %d lines at a start, not %d. If a new one names a fault an operator can fix "+
					"before a start, have check-config say it too (offlineLines); then set the count and the reason in "+
					"startWriters", name, got, want.lines)
			}
		}
	}
	for name := range startWriters {
		if !found[name] {
			t.Errorf("no function %s: update startWriters", name)
		}
	}
}
