package port49d

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// applyStoreRoles runs `port49d store-roles` for the fleet and applies every
// command it prints as etcd's root, as an operator does. A command that says
// something already exists is fine.
func applyStoreRoles(t *testing.T, f *fleet, srv *etcdtest.Server) {
	t.Helper()
	var out, errs bytes.Buffer
	if code := storeRolesCmd([]string{"--config", f.daemon, "--broker-config", f.broker}, &out, &errs); code != 0 {
		t.Fatalf("port49d store-roles: %d %s", code, errs.String())
	}
	root, ctx := srv.Client(t, "root"), context.Background()
	for _, line := range strings.Split(out.String(), "\n") {
		w := strings.Fields(line)
		if len(w) < 3 || w[0] != "etcdctl" {
			continue
		}
		var err error
		switch {
		case w[1] == "role" && w[2] == "add":
			_, err = root.RoleAdd(ctx, w[3])
		case w[1] == "role" && w[2] == "grant-permission":
			perm, key, end := clientv3.PermRead, w[len(w)-1], ""
			if w[4] == "readwrite" {
				perm = clientv3.PermReadWrite
			}
			if w[5] == "--prefix=true" {
				end = clientv3.GetPrefixRangeEnd(key)
			}
			_, err = root.RoleGrantPermission(ctx, w[3], key, end, clientv3.PermissionType(perm))
		case w[1] == "user" && w[2] == "add":
			_, err = root.UserAddWithOptions(ctx, w[3], "", &clientv3.UserAddOptions{NoPassword: true})
		case w[1] == "user" && w[2] == "grant-role":
			_, err = root.UserGrantRole(ctx, w[3], w[4])
		default:
			t.Fatalf("store-roles printed a command this test does not know: %q", line)
		}
		if err != nil && !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("applying %q: %v", line, err)
		}
	}
}

// When etcd refuses even meta/ping, whatever the cause, port49d says so in the
// same words, and applying everything 'port49d store-roles' prints makes the
// probe pass again.
func TestEveryLostRoleIsRepairedByStoreRoles(t *testing.T) {
	const R = "/port49/v1/"
	causes := map[string]func(t *testing.T, root *clientv3.Client){
		"the user lost its role": func(t *testing.T, root *clientv3.Client) {
			if _, err := root.UserRevokeRole(context.Background(), "port49-daemon", etcdstore.RoleDaemon); err != nil {
				t.Fatal(err)
			}
		},
		"the role was deleted": func(t *testing.T, root *clientv3.Client) {
			if _, err := root.RoleDelete(context.Background(), etcdstore.RoleDaemon); err != nil {
				t.Fatal(err)
			}
		},
		"the user was deleted": func(t *testing.T, root *clientv3.Client) {
			if _, err := root.UserDelete(context.Background(), "port49-daemon"); err != nil {
				t.Fatal(err)
			}
		},
		"the role lost meta/ping and a read": func(t *testing.T, root *clientv3.Client) {
			ctx := context.Background()
			if _, err := root.RoleRevokePermission(ctx, etcdstore.RoleDaemon, R+"meta/ping", ""); err != nil {
				t.Fatal(err)
			}
			if _, err := root.RoleRevokePermission(ctx, etcdstore.RoleDaemon, R+"r/", clientv3.GetPrefixRangeEnd(R+"r/")); err != nil {
				t.Fatal(err)
			}
			if _, err := root.RoleGrantPermission(ctx, etcdstore.RoleDaemon, R+"r/", clientv3.GetPrefixRangeEnd(R+"r/"),
				clientv3.PermissionType(clientv3.PermWrite)); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, break_ := range causes {
		t.Run(name, func(t *testing.T) {
			every := writeProbeEvery
			t.Cleanup(func() { writeProbeEvery = every })
			writeProbeEvery = 200 * time.Millisecond
			var out, log syncBuffer
			e, o := stderr, stdout
			t.Cleanup(func() { stderr, stdout = e, o })
			stderr, stdout = &out, &log
			f := splitFleet(t)
			startBroker(t, f.broker, &out, 1)
			waitFor(t, &out, "runner: recorded bundle ")
			runSplitDaemon(t, f.daemon, &out, 1)

			break_(t, f.srv.Client(t, "root"))
			waitWithin(t, &out, "etcd refuses port49d even the one key every role may read, so token logins fail. "+
				"port49d's etcd user, its role or that role's grants are missing. "+
				"Run 'port49d store-roles' and apply every command it prints, as etcd's root.", 20*time.Second)
			waitWithin(t, &out, "closing every listener so that devices use their local method", 20*time.Second)

			applyStoreRoles(t, f, f.srv)
			waitWithin(t, &out, "port49d: store: 5 consecutive write probes were accepted", 40*time.Second)
			// Applying it again changes nothing and breaks nothing.
			applyStoreRoles(t, f, f.srv)
		})
	}
}
