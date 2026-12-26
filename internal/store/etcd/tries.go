package etcd

import (
	"context"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/blanketfish/port49/internal/store"
)

// signInTriesRec is sa/<key> for a person: the count, the last counted
// try's time (the count ends store.SignInCountLife after it) and the end of
// the wait in force. The record's lease follows that end.
type signInTriesRec struct {
	N     int       `json:"n"`
	Last  time.Time `json:"last"`
	Until time.Time `json:"until,omitzero"`
	// Wait is the length the wait in force was scheduled at.
	Wait time.Duration `json:"wait,omitempty"`
}

func (r signInTriesRec) live(now time.Time) bool {
	return now.Before(r.Last.Add(store.SignInCountLife))
}

// NoteSignInTry judges and counts one try by a compare on the record's
// revision, so every racer is told its own count. A try inside a wait writes
// nothing.
func (s *Store) NoteSignInTry(ctx context.Context, key string, free int) (store.SignInTry, error) {
	if key == "" {
		return store.SignInTry{}, store.ErrNoKey
	}
	now := s.now()
	var out store.SignInTry
	err := casAs(ctx, s.tok, s.tokLeases, s.k.signInAttempts(key), "sign-in try count",
		func(r signInTriesRec) bool { return r.live(now) },
		func(r *signInTriesRec, found bool) (bool, time.Time, bool, error) {
			if until := store.ClampSignInWait(r.Until, now, r.Wait); now.Before(until) {
				out = store.SignInTry{Held: true, Until: until}
				return false, time.Time{}, false, nil
			}
			out = store.SignInTry{Prev: r.Until}
			r.N++
			r.Last = now
			if w := store.SignInWait(r.N, free); w > 0 {
				r.Until, r.Wait = now.Add(w), w
				out.Until = r.Until
			}
			out.N = r.N
			return true, now.Add(store.SignInCountLife), false, nil
		})
	if err != nil {
		return store.SignInTry{}, err
	}
	return out, nil
}

// UndoSignInTry gives one back, never below zero, with the wait it started
// when that is still the record's; the lease stays as it is.
func (s *Store) UndoSignInTry(ctx context.Context, key string, t store.SignInTry) error {
	now := s.now()
	return casAs(ctx, s.tok, s.tokLeases, s.k.signInAttempts(key), "sign-in try count",
		func(r signInTriesRec) bool { return r.live(now) },
		func(r *signInTriesRec, found bool) (bool, time.Time, bool, error) {
			if !found || r.N <= 0 {
				return false, time.Time{}, false, nil
			}
			r.N--
			if !t.Until.IsZero() && r.Until.Equal(t.Until) {
				r.Until, r.Wait = t.Prev, 0
			}
			return true, time.Time{}, true, nil
		})
}

// ClearSignInTries deletes the record and returns the count it held (zero
// for none, or one past its life), in one step.
func (s *Store) ClearSignInTries(ctx context.Context, key string) (int, error) {
	k := s.k.signInAttempts(key)
	for {
		var r signInTriesRec
		mod, ok, err := getJSONAs(ctx, s.tok, k, "sign-in try count", &r)
		if err != nil || !ok {
			return 0, err
		}
		resp, err := s.tok.Txn(ctx).If(unchanged(k, mod)).Then(clientv3.OpDelete(k)).Commit()
		if err != nil {
			return 0, unavailable(err)
		}
		if !resp.Succeeded {
			continue
		}
		if !r.live(s.now()) {
			return 0, nil
		}
		return r.N, nil
	}
}
