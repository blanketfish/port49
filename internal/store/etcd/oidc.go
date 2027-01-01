package etcd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
)

// onceRec is on/<key> (plan 7h).
type onceRec struct {
	Value     []byte    `json:"value"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PutOnce writes key only where no live record is, by a compare on its
// revision. A record that does not decode is refused: it may be the mark of a
// sign-in that was used already, and writing over it would accept it twice.
func (s *Store) PutOnce(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if key == "" {
		return false, store.ErrNoKey
	}
	if ttl <= 0 {
		return false, store.ErrBadTTL
	}
	now := s.now()
	wrote := false
	err := casAs(ctx, s.tok, s.tokLeases, s.k.once(key), "once-only record", func(r onceRec) bool { return now.Before(r.ExpiresAt) },
		func(r *onceRec, found bool) (bool, time.Time, bool, error) {
			if found {
				wrote = false
				return false, time.Time{}, false, nil
			}
			*r = onceRec{Value: value, ExpiresAt: now.Add(ttl)}
			wrote = true
			return true, r.ExpiresAt, false, nil
		})
	return wrote && err == nil, err
}

// TakeOnce deletes key if it is still the record read, and returns its
// value; a lost race reads again, and finds it gone.
func (s *Store) TakeOnce(ctx context.Context, key string) ([]byte, error) {
	k := s.k.once(key)
	for {
		var r onceRec
		mod, ok, err := getJSONAs(ctx, s.tok, k, "once-only record", &r)
		switch {
		case errors.Is(err, errNotDecoded):
			// A record that cannot be read is deleted and is no record: it
			// never stands in the way of the next one.
			if resp, derr := s.tok.Txn(ctx).If(unchanged(k, mod)).Then(clientv3.OpDelete(k)).Commit(); derr != nil {
				return nil, unavailable(derr)
			} else if !resp.Succeeded {
				continue
			}
			return nil, store.ErrNotFound
		case err != nil:
			return nil, err
		case !ok:
			return nil, store.ErrNotFound
		}
		resp, err := s.tok.Txn(ctx).If(unchanged(k, mod)).Then(clientv3.OpDelete(k)).Commit()
		if err != nil {
			return nil, unavailable(err)
		}
		if !resp.Succeeded {
			continue
		}
		if !s.now().Before(r.ExpiresAt) {
			return nil, store.ErrNotFound // expired: deleted all the same
		}
		return r.Value, nil
	}
}

// ownerRec is oo/<OIDCKey>: every principal minting under it (Ruling 24),
// and the latest of their expiries, which the record's lease follows.
type ownerRec struct {
	Principals []ownerEntry `json:"principals"`
	ExpiresAt  time.Time    `json:"expires_at"`
}

type ownerEntry struct {
	Principal string    `json:"principal"`
	WrittenAt time.Time `json:"written_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// PutOIDCOwner merges principal into the record by a compare on its
// revision: a concurrent write of another principal is read again and kept,
// never overwritten (pre-flight I-1).
func (s *Store) PutOIDCOwner(ctx context.Context, key, principal string, ttl time.Duration) error {
	if key == "" {
		return store.ErrNoKey
	}
	if principal == "" {
		return store.ErrNoPrincipal
	}
	if ttl <= 0 {
		return store.ErrBadTTL
	}
	now := s.now()
	return casAsMint(ctx, s.tok, s.tokLeases, s.k.oidcOwner(key), "OIDC owner record", func(r ownerRec) bool { return now.Before(r.ExpiresAt) },
		func(r *ownerRec, found bool) (bool, time.Time, bool, error) {
			var live []ownerEntry
			if found {
				for _, e := range r.Principals {
					if now.Before(e.ExpiresAt) && e.Principal != principal {
						live = append(live, e)
					}
				}
			}
			exp := now.Add(ttl)
			if found {
				for _, e := range r.Principals {
					if e.Principal == principal && e.ExpiresAt.After(exp) {
						exp = e.ExpiresAt
					}
				}
			}
			next := ownerRec{Principals: append(live, ownerEntry{Principal: principal, WrittenAt: now, ExpiresAt: exp})}
			for _, e := range next.Principals {
				next.ExpiresAt = laterOf(next.ExpiresAt, e.ExpiresAt)
			}
			*r = next
			return true, next.ExpiresAt, false, nil
		})
}

func (s *Store) OIDCOwner(ctx context.Context, key string) (store.OIDCOwner, error) {
	var r ownerRec
	_, ok, err := getJSONAs(ctx, s.tok, s.k.oidcOwner(key), "OIDC owner record", &r)
	if err != nil {
		return store.OIDCOwner{}, err
	}
	now := s.now()
	var o store.OIDCOwner
	for _, e := range r.Principals {
		if ok && now.Before(e.ExpiresAt) {
			o.Principals = append(o.Principals, store.OwnerPrincipal{Principal: e.Principal, WrittenAt: e.WrittenAt,
				ExpiresAt: e.ExpiresAt})
		}
	}
	if len(o.Principals) == 0 {
		return store.OIDCOwner{}, store.ErrNotFound
	}
	slices.SortFunc(o.Principals, func(a, b store.OwnerPrincipal) int { return strings.Compare(a.Principal, b.Principal) })
	return o, nil
}

// logoutRec is lo/<OIDCKey>.
type logoutRec struct {
	At        time.Time `json:"at"`
	Origin    string    `json:"origin"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Store) PutLogout(ctx context.Context, l store.Logout, ttl time.Duration) error {
	if l.Key == "" {
		return store.ErrNoKey
	}
	if ttl <= 0 {
		return store.ErrBadTTL
	}
	now := s.now()
	k := s.k.logout(l.Key)
	for {
		err := casAs(ctx, s.tok, s.tokLeases, k, "logout record", func(r logoutRec) bool { return now.Before(r.ExpiresAt) },
			func(r *logoutRec, found bool) (bool, time.Time, bool, error) {
				next := logoutRec{At: l.At, Origin: l.Origin, ExpiresAt: now.Add(ttl)}
				if found {
					if r.At.After(l.At) {
						next.At, next.Origin = r.At, r.Origin
					}
					next.ExpiresAt = laterOf(next.ExpiresAt, r.ExpiresAt)
				}
				*r = next
				return true, next.ExpiresAt, false, nil
			})
		if !errors.Is(err, errNotDecoded) {
			return err
		}
		// A record that cannot be read is replaced by this logout, at the
		// later of its own time and now: the record it replaces may have been
		// later than the logout's own time.
		var old logoutRec
		mod, _, gerr := getJSONAs(ctx, s.tok, k, "logout record", &old)
		if !errors.Is(gerr, errNotDecoded) {
			if gerr != nil {
				return gerr
			}
			continue // it was replaced since: read again
		}
		if f := afterUnreadableRead; f != nil {
			f()
		}
		next := logoutRec{At: laterTime(l.At, now), Origin: l.Origin, ExpiresAt: now.Add(ttl)}
		body, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if ok, err := commit(ctx, s.tok, s.tokLeases, []clientv3.Cmp{unchanged(k, mod)},
			[]put{{key: k, val: body, exp: next.ExpiresAt}}); err != nil || ok {
			return err
		}
	}
}

func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// GetLogout reads the logout under key. A record that cannot be read is
// replaced by a readable one at the moment it is read (replaceLogout), so
// every broker holds one time for it; if the store does not take the
// replacement, the read is refused.
func (s *Store) GetLogout(ctx context.Context, key string) (store.Logout, error) {
	k := s.k.logout(key)
	for try := 0; try < 8; try++ {
		var r logoutRec
		mod, ok, err := getJSONAs(ctx, s.tok, k, "logout record", &r)
		switch {
		case errors.Is(err, errNotDecoded):
			l, landed, _, werr := s.replaceLogout(ctx, k, mod)
			if werr != nil {
				return store.Logout{}, fmt.Errorf("%w (key_sha256 %s): it could not be replaced: %w", err, keyHash(k), werr)
			}
			if landed {
				l.Key = key
				return l, nil
			}
			continue // another writer won the compare: read what it wrote
		case err != nil:
			return store.Logout{}, err
		case !ok || !s.now().Before(r.ExpiresAt):
			return store.Logout{}, store.ErrNotFound
		}
		return store.Logout{Key: key, At: r.At, Origin: r.Origin}, nil
	}
	return store.Logout{}, fmt.Errorf("%w (key_sha256 %s): it kept changing while it was replaced", errNotDecoded, keyHash(k))
}

func keyHash(etcdKey string) string {
	sum := sha256.Sum256([]byte(etcdKey))
	return hex.EncodeToString(sum[:8])
}

// replaceLogout writes a readable logout, as of now and on a lease, over the
// record at etcdKey that was read unreadable at mod, by a compare on that
// revision. landed is false when another writer changed the record first. It
// says what an operator needs once for each record it finds.
func (s *Store) replaceLogout(ctx context.Context, etcdKey string, mod int64) (l store.Logout, landed bool, rev int64, err error) {
	s.saidUnreadableLogout(etcdKey, mod)
	if f := repairLogoutFault; f != nil {
		if err := f(); err != nil {
			return store.Logout{}, false, 0, unavailable(err)
		}
	}
	now := s.now()
	r := logoutRec{At: now, Origin: standInOrigin, ExpiresAt: now.Add(unreadableLogoutHolds)}
	body, err := json.Marshal(r)
	if err != nil {
		return store.Logout{}, false, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, writeBackTimeout)
	defer cancel()
	ok, rev, err := commitRev(ctx, s.tok, s.tokLeases, []clientv3.Cmp{unchanged(etcdKey, mod)},
		[]put{{key: etcdKey, val: body, exp: r.ExpiresAt}})
	if err != nil {
		return store.Logout{}, false, 0, err
	}
	return store.Logout{At: r.At, Origin: r.Origin}, ok, rev, nil
}

// saidUnreadableLogout says once for each record, at each revision, that a
// logout record cannot be read.
func (s *Store) saidUnreadableLogout(etcdKey string, mod int64) {
	id := fmt.Sprintf("%s@%d", keyHash(etcdKey), mod)
	s.saidMu.Lock()
	defer s.saidMu.Unlock()
	if s.said == nil || len(s.said) > 4096 {
		s.said = map[string]struct{}{}
	}
	if _, ok := s.said[id]; ok {
		return
	}
	s.said[id] = struct{}{}
	s.logf("etcd: a logout record cannot be read (key_sha256 %s). The person or session it names must sign in again. "+
		"Nothing to do unless this repeats.", keyHash(etcdKey))
}

// mfaProofRec is mp/<key> (plan 9c).
type mfaProofRec struct {
	Method    string    `json:"method"`
	At        time.Time `json:"at"`
	ExpiresAt time.Time `json:"expires_at"`
	Sealed    []byte    `json:"sealed,omitempty"`
}

// PutMFAProof keeps the later At and the later expiry, by a compare on the
// record's revision, as PutLogout does.
func (s *Store) PutMFAProof(ctx context.Context, p store.MFAProof, ttl time.Duration) error {
	if p.Key == "" {
		return store.ErrNoKey
	}
	if ttl <= 0 {
		return store.ErrBadTTL
	}
	now := s.now()
	return casRepair(ctx, s.tok, s.tokLeases, s.k.mfaProof(p.Key), "per-login proof", func(r mfaProofRec) bool { return now.Before(r.ExpiresAt) },
		func(r *mfaProofRec, found bool) (bool, time.Time, bool, error) {
			next := mfaProofRec{Method: p.Method, At: p.At, ExpiresAt: now.Add(ttl), Sealed: p.Sealed}
			if found {
				if r.At.After(p.At) {
					next.Method, next.At, next.Sealed = r.Method, r.At, r.Sealed
				}
				next.ExpiresAt = laterOf(next.ExpiresAt, r.ExpiresAt)
			}
			*r = next
			return true, next.ExpiresAt, false, nil
		})
}

func (s *Store) GetMFAProof(ctx context.Context, key string) (store.MFAProof, error) {
	var r mfaProofRec
	_, ok, err := getJSONAs(ctx, s.tok, s.k.mfaProof(key), "per-login proof", &r)
	switch {
	case errors.Is(err, errNotDecoded):
		return store.MFAProof{}, store.ErrNotFound // a proof that cannot be read is no proof
	case err != nil:
		return store.MFAProof{}, err
	case !ok || !s.now().Before(r.ExpiresAt):
		return store.MFAProof{}, store.ErrNotFound
	}
	return store.MFAProof{Key: key, Method: r.Method, At: r.At, Sealed: r.Sealed}, nil
}

// Logouts is every live logout record at one revision, which it returns
// (store.LogoutFeed; plan 11a, R26), read a page at a time as the marks are
// (pre-flight I14): a logout record lives a day on a broker that issues, so
// the set can be large. A record that does not decode is said by its key and
// skipped.
func (s *Store) Logouts(ctx context.Context) (uint64, []store.LogoutEntry, error) {
	prefix := s.k.family(famLogout)
	end := clientv3.GetPrefixRangeEnd(prefix)
	from, rev := prefix, int64(0)
	now := s.now()
	var out []store.LogoutEntry
	for {
		opts := []clientv3.OpOption{clientv3.WithRange(end), clientv3.WithLimit(500)}
		if rev > 0 {
			opts = append(opts, clientv3.WithRev(rev))
		}
		resp, err := s.tok.Get(clientv3.WithRequireLeader(ctx), from, opts...)
		if errors.Is(err, rpctypes.ErrCompacted) {
			return 0, nil, store.ErrCompacted
		}
		if err != nil {
			return 0, nil, unavailable(err)
		}
		if rev == 0 {
			rev = resp.Header.Revision
		}
		for _, kv := range resp.Kvs {
			e, ok := s.logoutEntry(ctx, prefix, kv.Key, kv.Value, kv.ModRevision)
			if ok && now.Before(e.Until) {
				out = append(out, e)
			}
		}
		if !resp.More || len(resp.Kvs) == 0 {
			break
		}
		from = string(resp.Kvs[len(resp.Kvs)-1].Key) + "\x00"
	}
	return uint64(rev), out, nil
}

// WatchLogouts calls fn for every put and delete of a logout record after
// `after`, as WatchRevocations does for the marks.
func (s *Store) WatchLogouts(ctx context.Context, after uint64, fn func(store.LogoutEntry, bool, uint64),
	progress func(uint64)) error {
	wctx, cancel := context.WithCancel(clientv3.WithRequireLeader(ctx))
	defer cancel()
	prefix := s.k.family(famLogout)
	ch := s.tok.Watch(wctx, prefix, clientv3.WithPrefix(), clientv3.WithRev(int64(after)+1),
		clientv3.WithProgressNotify())
	for resp := range ch {
		if err := resp.Err(); err != nil {
			if resp.CompactRevision > 0 || errors.Is(err, rpctypes.ErrCompacted) {
				return store.ErrCompacted
			}
			return unavailable(err)
		}
		if resp.IsProgressNotify() {
			progress(uint64(resp.Header.Revision))
			continue
		}
		for _, ev := range resp.Events {
			rev := uint64(ev.Kv.ModRevision)
			if ev.Type == clientv3.EventTypeDelete {
				if k, err := url.PathUnescape(strings.TrimPrefix(string(ev.Kv.Key), prefix)); err == nil {
					fn(store.LogoutEntry{Logout: store.Logout{Key: k}}, true, rev)
				}
				continue
			}
			if e, ok := s.logoutEntry(wctx, prefix, ev.Kv.Key, ev.Kv.Value, ev.Kv.ModRevision); ok {
				fn(e, false, rev)
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("%w: the logouts watch ended", store.ErrUnavailable)
}

// DeleteLogout removes the logout record under key if it is still the one
// read at rev (LogoutEntry.Rev): a pending logout the runner forwarded to
// the directory (placement.ForwardPending). A record written since, a second
// logout of the same key, stays pending for the next pass, as DeleteRevocation
// leaves a mark made since its read. None, or one changed, is not an error.
func (s *Store) DeleteLogout(ctx context.Context, key string, rev uint64) error {
	k := s.k.logout(key)
	_, err := s.tok.Txn(ctx).If(clientv3.Compare(clientv3.ModRevision(k), "=", int64(rev))).
		Then(clientv3.OpDelete(k)).Commit()
	return unavailable(err)
}

// unreadableLogoutHolds is how long a logout that does not read stands in a
// process's set: longer than any logout record's life (a token is held for
// at most 24 hours, max_token_age, and a certificate for at most the same,
// issuer.MaxLifetime). The record's lease ends it first; a delete or a
// readable record replaces it sooner.
const unreadableLogoutHolds = 48 * time.Hour

// logoutEntry decodes one lo/ key and value read at revision mod. A record
// that does not decode, or has no end time, is replaced by a readable logout
// as of now (replaceLogout), which is the entry; if the store does not take
// the replacement, the entry stands in the feed alone, as of now. ok is false
// only for a key that names nothing.
func (s *Store) logoutEntry(ctx context.Context, prefix string, key, value []byte, mod int64) (store.LogoutEntry, bool) {
	k, err := url.PathUnescape(strings.TrimPrefix(string(key), prefix))
	if err != nil || k == "" {
		s.logf("etcd: a logout record's key (key_sha256 %s) names nothing; the logouts feed skipped it", keyHash(string(key)))
		return store.LogoutEntry{}, false
	}
	var r logoutRec
	if json.Unmarshal(value, &r) == nil && !r.undated() {
		return store.LogoutEntry{Logout: store.Logout{Key: k, At: r.At, Origin: r.Origin}, Until: r.ExpiresAt, Rev: uint64(mod)}, true
	}
	l, landed, rev, err := s.replaceLogout(ctx, string(key), mod)
	now := s.now()
	switch {
	case err != nil || !landed:
		// The store did not take the replacement, or another writer's won the
		// compare: this load holds the logout as of now, and the feed brings
		// the winner's record.
		return store.LogoutEntry{Logout: store.Logout{Key: k, At: now, Origin: standInOrigin},
			Until: now.Add(unreadableLogoutHolds), Rev: uint64(mod)}, true
	}
	l.Key = k
	return store.LogoutEntry{Logout: l, Until: now.Add(unreadableLogoutHolds), Rev: uint64(rev)}, true
}

// PurgeOnceRecords deletes every on/ and mp/ record, a page at a time as
// PurgeTokens deletes tokens, and counts them. It runs with the keyspace
// held, at a takeover: a record put mid-purge is purged by a later page or
// left, never half-deleted.
func (s *Store) PurgeOnceRecords(ctx context.Context) (int, error) {
	n := 0
	for _, fam := range []string{famOnce, famMFAProof} {
		prefix := s.k.family(fam)
		end := clientv3.GetPrefixRangeEnd(prefix)
		for {
			resp, err := s.tok.Get(ctx, prefix, clientv3.WithRange(end), clientv3.WithLimit(purgePage), clientv3.WithKeysOnly())
			if err != nil {
				return n, unavailable(err)
			}
			if len(resp.Kvs) == 0 {
				break
			}
			last := string(resp.Kvs[len(resp.Kvs)-1].Key)
			del, err := s.tok.Delete(ctx, string(resp.Kvs[0].Key), clientv3.WithRange(last+"\x00"))
			if err != nil {
				return n, unavailable(err)
			}
			n += int(del.Deleted)
		}
	}
	return n, nil
}

// standInOrigin is the origin a logout carries that was written in place of
// a record that could not be read.
const standInOrigin = "stands in for a logout record that could not be read"

// repairLogoutFault is set by a test: it runs before a replacement is
// written, and an error it returns is the write's.
var repairLogoutFault func() error

// afterUnreadableRead is set by a test: it runs after a write path has read a
// record that cannot be read, before it writes.
var afterUnreadableRead func()

// writeBackTimeout bounds a write-back of an unreadable logout.
var writeBackTimeout = 5 * time.Second
