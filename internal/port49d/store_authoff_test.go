package port49d

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/config"
	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// With etcd's authentication off, which is how a new etcd starts, port49d and the broker refuse to
// start. The refusal must tell the operator the command that fixes it, in the words of etcdctl,
// not only that the roles are "not in force": a reader who ran the roles script and nothing else
// has no other way to learn that authentication is a separate step.
func TestTheRolesRefusalNamesEtcdctlAuthEnableWhenAuthIsOff(t *testing.T) {
	const prefix = "/port49/"
	srv := etcdtest.Start(t, etcdtest.Options{TLS: true}) // no EnableAuth: authentication is off
	open := func(cn string) (*etcdstore.Store, *x509.Certificate) {
		tc := srv.TLS(t, cn)
		s, err := etcdstore.Open(etcdstore.Config{Endpoints: []string{srv.Endpoint}, TLS: tc, Prefix: prefix})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		leaf, err := x509.ParseCertificate(tc.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return s, leaf
	}
	d, dl := open("port49d")
	b, bl := open("port49-broker")
	e := &config.EtcdConfig{CallTimeout: 2 * time.Second, Roles: config.RolesEnforced}
	ref := storeRef{at: "stores.directory", scope: etcdstore.ScopeShared}
	certs := map[string]*x509.Certificate{"port49d": dl, "broker": bl}

	// Only port49d can tell: with authentication off the broker's identity is allowed everything it
	// asks for, so its check passes.
	if err := checkRoles(context.Background(), nil, b, e, certs, ref); err != nil {
		t.Errorf("port49-broker: authentication off is not something its check can see: %v", err)
	}
	err := checkRoles(context.Background(), d, nil, e, certs, ref)
	if err == nil {
		t.Fatal("port49d: with authentication off, the roles check passed")
	}
	for _, want := range []string{"etcdctl auth enable", "etcdctl auth status", "port49d store-roles"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("port49d: the refusal does not say %q:\n%v", want, err)
		}
	}
}
