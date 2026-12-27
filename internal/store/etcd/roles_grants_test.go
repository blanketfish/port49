package etcd

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

var allScopes = map[string]Scope{"shared": ScopeShared, "session": ScopeSession, "directory": ScopeDirectory}

// probedKeys is the keys a start probes as required for an identity, with
// reading and writing told apart.
func probedKeys(s *Store, broker bool, scope Scope) (reads, writes []string) {
	for _, p := range s.requiredProbes(context.Background(), broker, scope) {
		switch {
		case strings.HasPrefix(p.what, "reading "):
			reads = append(reads, strings.TrimPrefix(p.what, "reading "))
		case strings.HasPrefix(p.what, "writing "):
			writes = append(writes, strings.TrimPrefix(p.what, "writing "))
		}
	}
	slices.Sort(reads)
	slices.Sort(writes)
	return
}

// The start probes what 'port49d store-roles' grants the daemon, no more and
// no less: a read of every grant, a write of every readwrite one. The probes
// and the printed grants come from RolesFor, so a family added to one is in
// the other (#94). The one exception is ku/, the report of which key version
// each device used: its grant is printed but never required, so an install
// with the older role starts and serves logins.
func TestTheDaemonsRequiredProbesAreExactlyItsGrants(t *testing.T) {
	const prefix = "/port49/"
	s := &Store{k: newKeys(prefix)}
	for name, scope := range allScopes {
		t.Run(name, func(t *testing.T) {
			var wantR, wantW []string
			for _, g := range RolesFor(prefix, scope) {
				if g.Role != RoleDaemon || g.Key == s.k.family(famKeyUse) {
					continue
				}
				wantR = append(wantR, g.Key)
				if g.Write {
					wantW = append(wantW, g.Key)
				}
			}
			slices.Sort(wantR)
			slices.Sort(wantW)
			gotR, gotW := probedKeys(s, false, scope)
			if !slices.Equal(gotR, wantR) || !slices.Equal(gotW, wantW) {
				t.Fatalf("probed reads %q writes %q;\ngranted reads %q writes %q", gotR, gotW, wantR, wantW)
			}
			if len(wantR) == 0 || (scope != ScopeDirectory && len(wantW) == 0) {
				t.Fatal("the daemon has no grants to probe")
			}
		})
	}
}

// familyConstants is every fam* constant of keys.go, by parsing it, so a
// family added there that no table lists fails the next test.
func familyConstants(t *testing.T) []string {
	f, err := parser.ParseFile(token.NewFileSet(), "keys.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if !strings.HasPrefix(n.Name, "fam") {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s is not a literal", n.Name)
				}
				v, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, v)
			}
		}
	}
	return out
}

// The broker's role is one grant on the whole keyspace; the start proves it
// per family, so a role granted family by family names the one it lacks. The
// families it probes are every family keys.go defines (shared, session) or
// the directory's, and each lies inside the grant 'port49d store-roles'
// prints (#94).
func TestTheBrokersRequiredProbesAreEveryFamilyItsGrantCovers(t *testing.T) {
	const prefix = "/port49/"
	s := &Store{k: newKeys(prefix)}
	for name, scope := range allScopes {
		t.Run(name, func(t *testing.T) {
			var root Grant
			for _, g := range RolesFor(prefix, scope) {
				if g.Role == RoleBroker {
					root = g
				}
			}
			gotR, gotW := probedKeys(s, true, scope)
			if !slices.Equal(gotR, gotW) {
				t.Fatalf("the broker reads %q and writes %q", gotR, gotW)
			}
			for _, key := range gotR {
				if key < root.Key || key >= root.RangeEnd {
					t.Fatalf("%q is probed but outside the broker's grant [%q, %q)", key, root.Key, root.RangeEnd)
				}
			}
			if scope == ScopeDirectory {
				// The directory's list is a subset of keys.go's families, and holds the
				// marks the directory daemon reads.
				shared := brokerFamilies(ScopeShared)
				for _, fam := range directoryFamilies {
					if !slices.Contains(shared, fam) {
						t.Errorf("directory family %q is not a shared family", fam)
					}
				}
				// The families the directory's judged probes touch, less the enrollment
				// mark's key, are exactly directoryFamilies: a new one fails here.
				var judged, want []string
				for _, p := range s.directoryJudgedProbes(context.Background()) {
					key := strings.TrimPrefix(strings.TrimPrefix(p.what, "reading "), "writing ")
					if key != s.k.enrollmentMark() && !slices.Contains(judged, key) {
						judged = append(judged, key)
					}
				}
				for _, fam := range directoryFamilies {
					want = append(want, s.k.family(fam))
				}
				slices.Sort(judged)
				slices.Sort(want)
				if !slices.Equal(judged, want) {
					t.Errorf("directory judged probes touch %q, directoryFamilies are %q", judged, want)
				}
				if !slices.Equal(brokerFamilies(ScopeDirectory), directoryFamilies) ||
					!slices.Contains(directoryFamilies, famMark) {
					t.Error("the directory broker's families are not directoryFamilies")
				}
				return
			}
			for _, fam := range familyConstants(t) {
				if !slices.Contains(gotR, newKeys(prefix).family(fam)) {
					t.Errorf("family %q is defined in keys.go and not probed for the broker", fam)
				}
			}
		})
	}
}

// grantLine is the line a refusal must hold.
func grantLine(role, perm string, g Grant) string {
	flag := ""
	if g.RangeEnd != "" {
		flag = "--prefix=true "
	}
	return "etcdctl role grant-permission " + role + " " + perm + " " + flag + g.Key + " "
}

func regrant(t *testing.T, srv *etcdtest.Server, g Grant, write bool) {
	t.Helper()
	perm := clientv3.PermissionType(clientv3.PermRead)
	if write {
		perm = clientv3.PermissionType(clientv3.PermReadWrite)
	}
	if _, err := srv.Client(t, "root").RoleGrantPermission(context.Background(), g.Role, g.Key, g.RangeEnd, perm); err != nil {
		t.Fatal(err)
	}
}

func revoke(t *testing.T, srv *etcdtest.Server, g Grant) {
	t.Helper()
	_, err := srv.Client(t, "root").RoleRevokePermission(context.Background(), g.Role, g.Key, g.RangeEnd)
	if err != nil && !errors.Is(err, rpctypes.ErrPermissionNotGranted) {
		t.Fatal(err)
	}
}

// A daemon role missing any one grant it needs, or holding it read-only where
// it writes, is refused at the start by the etcdctl line that adds it, in
// every keyspace (#94). Nothing is written by the probes.
func TestTheDaemonsStartNamesAMissingGrant(t *testing.T) {
	const prefix = "/port49/"
	for name, scope := range allScopes {
		t.Run(name, func(t *testing.T) {
			srv := provisionedFor(t, prefix, scope)
			ctx := context.Background()
			d := openAs(t, srv, "port49-daemon", prefix)
			if err := d.CheckIdentityAt(ctx, false, scope); err != nil {
				t.Fatalf("the daemon under its full roles: %v", err)
			}
			for _, g := range RolesFor(prefix, scope) {
				if g.Role != RoleDaemon || g.Key == newKeys(prefix).family(famKeyUse) {
					continue // ku/ is never required at the start: TestAMissingKeyUseGrantNeverStopsADaemon
				}
				full := "read"
				if g.Write {
					full = "readwrite"
				}
				broken := map[string]func(){"absent": func() { revoke(t, srv, g) }}
				if g.Write {
					broken["read only"] = func() {
						revoke(t, srv, g)
						regrant(t, srv, g, false)
					}
				}
				for how, brk := range broken {
					brk()
					err := d.CheckIdentityAt(ctx, false, scope)
					revoke(t, srv, g)
					regrant(t, srv, g, g.Write)
					if !errors.Is(err, ErrMissingGrant) || !strings.Contains(err.Error(), grantLine(RoleDaemon, full, g)) {
						t.Errorf("%s %s: %v, want ErrMissingGrant naming %q", how, g.Key, err, grantLine(RoleDaemon, full, g))
					}
				}
			}
			if err := d.CheckIdentityAt(ctx, false, scope); err != nil {
				t.Fatalf("the daemon after every grant was restored: %v", err)
			}
			resp, err := srv.Client(t, "root").Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly())
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.Kvs) != 0 {
				t.Fatalf("the start wrote %q", resp.Kvs[0].Key)
			}
		})
	}
}

// A broker role granted family by family and lacking any one is refused at
// the start by the etcdctl line for that family (#94).
func TestTheBrokersStartNamesAMissingGrant(t *testing.T) {
	const prefix = "/port49/"
	for name, scope := range allScopes {
		t.Run(name, func(t *testing.T) {
			srv := provisionedFor(t, prefix, scope)
			ctx := context.Background()
			b := openAs(t, srv, "port49-broker", prefix)
			var fams []Grant
			for _, g := range RolesFor(prefix, scope) {
				if g.Role == RoleBroker {
					revoke(t, srv, g)
				}
			}
			s := &Store{k: newKeys(prefix)}
			reads, _ := probedKeys(s, true, scope)
			for _, key := range reads {
				g := Grant{Role: RoleBroker, Key: key, RangeEnd: clientv3.GetPrefixRangeEnd(key), Write: true}
				fams = append(fams, g)
				regrant(t, srv, g, true)
			}
			if err := b.CheckIdentityAt(ctx, true, scope); err != nil {
				t.Fatalf("the broker granted family by family: %v", err)
			}
			for _, g := range fams {
				revoke(t, srv, g)
				err := b.CheckIdentityAt(ctx, true, scope)
				regrant(t, srv, g, true)
				if !errors.Is(err, ErrMissingGrant) || !strings.Contains(err.Error(), grantLine(RoleBroker, "readwrite", g)) {
					t.Errorf("without %s: %v, want ErrMissingGrant naming %q", g.Key, err, grantLine(RoleBroker, "readwrite", g))
				}
			}
		})
	}
}

// The start's write probe is a transaction whose compare cannot hold, and
// etcd refuses it for a role lacking write whatever the compare, and writes
// nothing for one that has it (#94, rule 2).
func TestAnIdleWriteProbeIsRefusedWithoutWriteAndWritesNothing(t *testing.T) {
	const prefix = "/port49/"
	k := newKeys(prefix)
	ro := k.family(famToken)
	srv := provisionedWith(t, prefix, nil, nil)
	root := srv.Client(t, "root")
	ctx := context.Background()
	g := Grant{Role: RoleDaemon, Key: ro, RangeEnd: clientv3.GetPrefixRangeEnd(ro)}
	revoke(t, srv, g)
	regrant(t, srv, g, false)
	d := openAs(t, srv, "port49-daemon", prefix)
	if err := d.probeRead(ctx, famToken); err != nil {
		t.Fatalf("the read the role still has: %v", err)
	}
	if err := d.probeWrite(ctx, famToken); !errors.Is(err, ErrRefused) {
		t.Fatalf("a no-op write for a role with read alone: %v", err)
	}
	if err := d.probeWrite(ctx, famReceipt); err != nil {
		t.Fatalf("a no-op write for a role with readwrite: %v", err)
	}
	resp, err := root.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Kvs) != 0 {
		t.Fatalf("a probe wrote %q", resp.Kvs[0].Key)
	}
}

// An identity refused every required probe holds no role (an unknown CN, or a
// user never granted its role): the role's grants are not shown missing, so
// the start says to check the user's roles, as a plain refusal, which keeps
// port49d's broker hint reachable (#94).
func TestAnIdentityWithNoRoleIsNotToldToGrantAPermission(t *testing.T) {
	const prefix = "/port49/"
	for name, scope := range allScopes {
		for _, broker := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/daemon", true: "/broker"}[broker], func(t *testing.T) {
				srv := provisionedWith(t, prefix, nil, map[string][]string{"port49-norole": {}})
				id := openAs(t, srv, "port49-norole", prefix)
				err := id.CheckIdentityAt(context.Background(), broker, scope)
				role := RoleDaemon
				if broker {
					role = RoleBroker
				}
				if err == nil || errors.Is(err, ErrMissingGrant) || !errors.Is(err, ErrRefused) ||
					!strings.Contains(err.Error(), "'etcdctl user get port49-norole' lists "+role) ||
					!strings.Contains(err.Error(), "(first refused: reading /port49/v1/") ||
					strings.Contains(err.Error(), "grant-permission") {
					t.Fatalf("a user with no role: %v", err)
				}
			})
		}
	}
}
