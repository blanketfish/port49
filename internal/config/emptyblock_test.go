package config

import (
	"strings"
	"testing"
)

// A block written with nothing under it is refused, naming it and what goes in it, by every reader of the file: the start, and
// the readers a SIGHUP and the commands use.
func TestABlockWrittenEmptyIsRefusedNamingIt(t *testing.T) {
	l := layoutIn(t)
	defer UseLayout(l)()
	for name, c := range map[string]struct{ body, block string }{
		"inventory":                  {minimalDaemon + "inventory:\n", "inventory"},
		"inventory.service":          {minimalDaemon + "inventory:\n  service:\n    # url: https://inv:8445\n", "inventory.service"},
		"stores":                     {"encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\nstores:\n", "stores"},
		"stores.directory":           {"encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\nstores:\n  directory:\n", "stores.directory"},
		"stores.directory.etcd":      {"encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\nstores:\n  directory:\n    etcd:\n", "stores.directory.etcd"},
		"stores.directory.etcd,keys": {"encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\nstores:\n  directory:\n    etcd:\n      # endpoints: [https://etcd-0:2379]\n", "stores.directory.etcd"},
		"stores.session":             {minimalDaemon + "  session:\n", "stores.session"},
		"stores.session.etcd":        {minimalDaemon + "  session:\n    etcd:\n", "stores.session.etcd"},
		"broker":                     {minimalDaemon + "broker:\n", "broker"},
		"broker.identity":            {"encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\nbroker:\n  identity:\n", "broker.identity"},
		"issuance":                   {strings.Replace(minimalBroker, "    humans:", "    issuance:\n    humans:", 1), "broker.identity.issuance"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadRole(t, RoleDaemon, c.body)
			if strings.HasPrefix(name, "broker.identity") || name == "issuance" {
				_, err = loadRole(t, RoleBroker, c.body)
			}
			if err == nil || !strings.Contains(err.Error(), c.block+" is empty") {
				t.Fatalf("the refusal does not name %s as empty: %v", c.block, err)
			}
			for _, read := range []func() error{
				func() error { _, e := InventoryServiceOf([]byte(c.body), RoleDaemon); return e },
				func() error { _, e := StoresBlocksFor([]byte(c.body), RoleDaemon); return e },
				func() error { _, e := RevocationsFile([]byte(c.body)); return e },
			} {
				if e := read(); e == nil || !strings.Contains(e.Error(), c.block+" is empty") {
					t.Errorf("a reader of the raw file accepts it: %v", e)
				}
			}
		})
	}
}

// inventory.service written null, or ~, is a decision: the chart's `service: null` takes the service out, and the devices come
// from the file. Every other block written null is refused as an empty one: `etcd: null` would run on the memory store.
func TestOnlyTheInventoryServiceMayBeWrittenNull(t *testing.T) {
	l := layoutIn(t)
	defer UseLayout(l)()
	for _, w := range []string{"null", "~"} {
		if _, err := loadRole(t, RoleDaemon, minimalDaemon+"inventory:\n  max_removed_percent: 20\n  service: "+w+"\n"); err != nil &&
			strings.Contains(err.Error(), "is empty") {
			t.Errorf("service: %s is refused: %v", w, err)
		}
		for name, body := range map[string]string{
			"stores.directory.etcd": "encryption:\n  current: {id: v2, secret_ref: env:PORT49_ENC_V2}\nstores:\n  directory:\n    etcd: " + w + "\n",
			"stores.session.etcd":   minimalDaemon + "  session:\n    etcd: " + w + "\n",
			"broker":                minimalDaemon + "broker: " + w + "\n",
			"inventory":             minimalDaemon + "inventory: " + w + "\n",
		} {
			if _, err := loadRole(t, RoleDaemon, body); err == nil || !strings.Contains(err.Error(), name+" is empty") {
				t.Errorf("%s: %s is not refused as empty: %v", name, w, err)
			}
		}
	}
}
