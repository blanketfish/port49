package directory

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/jcmturner/gofork/encoding/asn1"
	"time"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// A KDC that gives one ticket of a few seconds, then refuses the key: what the replaced client, which nothing destroys, does.
func TestAClosedKerberosClientSignsInNoMore(t *testing.T) {
	const life = 12 * time.Second
	var cr *Credentials
	var logins, issued atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serve := func(c net.Conn) {
		defer c.Close()
		var n [4]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint32(n[:]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		var req messages.ASReq
		if err := req.Unmarshal(b); err != nil {
			t.Log("not an AS_REQ", err)
			return
		}
		var out []byte
		if issued.Add(1) == 1 {
			et := req.ReqBody.EType[0]
			key, kvno, err := cr.krb.Credentials.Keytab().GetEncryptionKey(req.ReqBody.CName, req.ReqBody.Realm, 0, et)
			if err != nil {
				t.Error(err)
				return
			}
			now := time.Now().UTC().Truncate(time.Second)
			enc := messages.EncKDCRepPart{Key: key, LastReqs: []messages.LastReq{{LRType: 0, LRValue: now}}, Nonce: req.ReqBody.Nonce,
				Flags: types.NewKrbFlags(), AuthTime: now, StartTime: now, EndTime: now.Add(life), SRealm: req.ReqBody.Realm, SName: req.ReqBody.SName}
			eb, err := enc.Marshal()
			if err != nil {
				t.Error(err)
				return
			}
			ed, err := crypto.GetEncryptedData(eb, key, keyusage.AS_REP_ENCPART, kvno)
			if err != nil {
				t.Error(err)
				return
			}
			rep := messages.ASRep{KDCRepFields: messages.KDCRepFields{PVNO: 5, MsgType: 11, CRealm: req.ReqBody.Realm, CName: req.ReqBody.CName,
				Ticket: messages.Ticket{TktVNO: 5, Realm: req.ReqBody.Realm, SName: req.ReqBody.SName, EncPart: types.EncryptedData{EType: et, KVNO: 1, Cipher: []byte("opaque")}}, EncPart: ed}}
			if out, err = rep.Marshal(); err != nil {
				t.Error(err)
				return
			}
		} else {
			if req.PAData.Contains(patype.PA_ENC_TIMESTAMP) {
				logins.Add(1)
			}
			e := messages.NewKRBError(req.ReqBody.SName, req.ReqBody.Realm, errorcode.KDC_ERR_PREAUTH_FAILED, "")
			info, err := asn1.Marshal(types.ETypeInfo2{{EType: 18}})
			if err != nil {
				t.Error(err)
			}
			if e.EData, err = asn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}}); err != nil {
				t.Error(err)
			}
			out, _ = e.Marshal()
		}
		binary.BigEndian.PutUint32(n[:], uint32(len(out)))
		_, _ = c.Write(append(n[:], out...))
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	cr = gssapiCredentials(t, ln.Addr().String())
	before := runtime.NumGoroutine()
	if err := cr.krb.Login(); err != nil {
		t.Fatal(err)
	}
	// The keytab is replaced as it is in a running broker: the pool takes a changed login, and frees the one it had.
	stub := func(context.Context, Server) (Client, error) { return &fakeConn{closed: make(chan struct{})}, nil }
	clk := newClock()
	pool := NewPool(poolCfg("us-west", west1), stub, noCheck, clk.Now, testMetrics(), (&lines{}).say)
	pool.SetRetire(cr.Close)
	if err := pool.Offer(context.Background(), stub); err != nil {
		t.Fatal(err)
	}
	time.Sleep(life + 2*time.Second)
	t.Logf("%d requests in all", issued.Load())
	if after := runtime.NumGoroutine(); after > before+2 { // the test's own server goroutines are in the +2
		t.Errorf("%d goroutines before the login, %d after Close", before, after)
	}
	if n := logins.Load(); n > 0 {
		t.Errorf("%d sign-ins with the replaced key at the KDC after Close", n)
	}
}

// A bind that reached its deadline has ended for the pool, but its Kerberos exchange goes on. The client is destroyed after it, not
// under it: no data race, and at most the one sign-in that the abandoned bind itself sends (none after Close).
func TestAKerberosClientIsNotDestroyedUnderAnAbandonedBind(t *testing.T) {
	answer := make(chan struct{})
	var with atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var n [4]byte
				if _, err := io.ReadFull(c, n[:]); err != nil {
					return
				}
				b := make([]byte, binary.BigEndian.Uint32(n[:]))
				_, _ = io.ReadFull(c, b)
				var req messages.ASReq
				if req.Unmarshal(b) != nil {
					return
				}
				if req.PAData.Contains(patype.PA_ENC_TIMESTAMP) {
					with.Add(1)
				}
				<-answer
				e := messages.NewKRBError(req.ReqBody.SName, req.ReqBody.Realm, errorcode.KDC_ERR_PREAUTH_REQUIRED, "")
				info, _ := asn1.Marshal(types.ETypeInfo2{{EType: 18}})
				e.EData, _ = asn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: info}})
				out, _ := e.Marshal()
				binary.BigEndian.PutUint32(n[:], uint32(len(out)))
				_, _ = c.Write(append(n[:], out...))
			}()
		}
	}()
	cr := gssapiCredentials(t, ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := bind(ctx, idleConn(t), Server{URI: "ldaps://dc-01:636"}, cr); err == nil {
		t.Fatal("the bind to a KDC that says nothing worked")
	}
	cr.Close() // the pool is done with this login while the abandoned exchange still runs
	close(answer)
	time.Sleep(500 * time.Millisecond)
	if n := with.Load(); n > 1 {
		t.Errorf("%d sign-ins with the key at the KDC, want at most the abandoned bind's one", n)
	}
}
