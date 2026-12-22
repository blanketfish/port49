package port49d

import (
	"strings"
	"testing"
	"time"

	"github.com/blanketfish/port49/internal/store/etcd"
	"github.com/blanketfish/port49/internal/store/etcd/etcdtest"
)

// A broker with a directory store of its own names the one that is full.
func TestTheBrokerNamesTheDirectoryStoreWhenThatIsFull(t *testing.T) {
	var out syncBuffer
	e := stderr
	t.Cleanup(func() { stderr = e })
	stderr = &out
	p := writeProbeEvery
	t.Cleanup(func() { writeProbeEvery = p })
	writeProbeEvery = time.Second
	f := splitFleet(t)
	dsrv, _ := rolesMemberScopedOpts(t, etcd.ScopeDirectory, etcdtest.Options{TLS: true, QuotaBytes: 2 << 20})
	f.twoStoresOn(t, dsrv)
	f.judged(t)
	fillEtcd(t, f.dsrv) // the broker's start writes its key window there
	_, stop := startBrokerNoWait(t, f.broker, &out, 1)
	defer stop()
	waitWithin(t, &out, "port49-broker: directory store: etcd, the directory store, is full: it answers reads and refuses writes, "+
		"so revocations and logouts cannot be recorded. Make room, then disarm: ", 20*time.Second)
	if strings.Contains(out.String(), "the session store, is full") {
		t.Fatalf("the session store was named:\n%s", out.String())
	}
}
