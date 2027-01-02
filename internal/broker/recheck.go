package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/certstatus"
	"github.com/blanketfish/port49/internal/printsafe"
	"github.com/blanketfish/port49/internal/store"
)

// A certificate with a live session or an unspent token is asked about again
// at its CA's OCSP responder every certificate_status.refresh_interval, by the
// region's runner, so a revocation ends a session whose owner does not come
// back (spec §13 decision 33, amended 2027-01). Only a verified "revoked"
// ends anything; a responder that is down, slow, wrong, replayed or does not
// know the certificate leaves every session as it is, whatever
// on_unavailable says.

// Rechecker is what the pass needs of the status checker: the answer of a
// list in force, a question asked although a kept answer is fresh, and the
// responder it goes to ("" when none applies).
type Rechecker interface {
	CoveredByCRL(leaf, issuer *x509.Certificate) (certstatus.Result, bool)
	Recheck(ctx context.Context, leaf, issuer *x509.Certificate) certstatus.Result
	ResponderOf(leaf *x509.Certificate) string
}

// The pass's limits (design §4). A pass asks at N per half interval, never
// below recheckMinRate or above recheckMaxRate a second, with at most
// recheckMaxOpen questions open at a time.
const (
	recheckMinRate   = 1.0
	recheckMaxRate   = 10.0
	recheckMaxOpen   = 8
	recheckKeepEvery = 30 * time.Minute // a process writes a certificate's record at most this often
	recheckKeepFor   = time.Hour        // a record nothing holds is deleted once older than this
	recheckFailsMax  = 5                // failures in a row before a responder is asked one question at a time
	recheckBackoff   = 30 * time.Second
	recheckBackoffTo = 5 * time.Minute
	recheckShared    = 4 // most open at one responder while another has certificates waiting
)

// certMethod is the Credential.Method of a client certificate.
const certMethod = "certificate"

// certRecordKey is the record key of a certificate: the key its contexts and
// tokens are indexed under.
func certRecordKey(leaf *x509.Certificate) string {
	return store.CertKey(leaf.Issuer.String(), leaf.SerialNumber.Text(16))
}

// keepCert writes the leaf and issuer of the certificate a request arrived
// with, so the pass can ask about it with nobody at the door. A process that
// wrote it within recheckKeepEvery writes nothing. An error means the record
// is not there: the request is refused, as when the token index cannot be
// written. A certificate no responder covers is not kept.
func (b *Broker) keepCert(ctx context.Context, cs *tls.ConnectionState, cred store.Credential) error {
	if b.CertRecs == nil || cs == nil || len(cs.VerifiedChains) == 0 || cred.Method != certMethod {
		return nil
	}
	rc, ok := b.CertStatus.(Rechecker)
	if !ok {
		return nil
	}
	if issued, _ := b.Issuer.Ends(cs.VerifiedChains); issued {
		return nil
	}
	chain := cs.VerifiedChains[0]
	if rc.ResponderOf(chain[0]) == "" {
		return nil // no responder to ask: nothing to keep it for
	}
	leaf, iss := chain[0], chain[0]
	if len(chain) > 1 {
		iss = chain[1]
	}
	key := certRecordKey(leaf)
	now := b.Now()
	b.mu.Lock()
	if at, ok := b.certKept[key]; ok && now.Sub(at) < recheckKeepEvery && !now.Before(at) {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	if err := b.CertRecs.PutCertRecord(ctx, store.CertRecord{Key: key, Leaf: leaf.Raw, Issuer: iss.Raw, WrittenAt: now}); err != nil {
		return err
	}
	b.mu.Lock()
	if b.certKept == nil || len(b.certKept) >= 4096 {
		for k, at := range b.certKept { // the map holds what is in use, and stays small
			if now.Sub(at) >= recheckKeepEvery {
				delete(b.certKept, k)
			}
		}
		if b.certKept == nil {
			b.certKept = map[string]time.Time{}
		}
	}
	b.certKept[key] = now
	b.mu.Unlock()
	return nil
}

// RecheckReport is what one pass found.
type RecheckReport struct {
	Records    int // certificates kept
	InUse      int // of those, with a session, a held connection or an unspent token
	Asked      int
	Good       int
	Revoked    int // told to the revocation queue
	Failed     int // asked, and the responder did not give a usable answer
	Unreadable int // records that did not open, or whose store could not be read
	Deleted    int
	Complete   bool // every certificate in use got an answer
	Took       time.Duration
}

// responderState is the run of failures of one responder's questions about
// one issuer's certificates, shared by the pass's workers. A responder that
// fails for one CA does not hold back its answers for another.
type responderState struct {
	fails     int
	confirmed bool // an answer came since the last failure
	open      int
	next      time.Time // with fails >= recheckFailsMax: the earliest of the next single question
	probed    time.Time // when the group was last asked
}

// backoff is the wait after the fails-th failure in a row: 30s, 1, 2, 4,
// then 5 minutes.
func backoff(fails int) time.Duration {
	d := recheckBackoff
	for i := recheckFailsMax; i < fails && d < recheckBackoffTo; i++ {
		d *= 2
	}
	return min(d, recheckBackoffTo)
}

// recheckState is the pass's memory between passes, kept on the broker.
type recheckState struct {
	mu         sync.Mutex
	responders map[string]*responderState // by responder and issuer
	openBy     map[string]int             // by responder
	why        map[string]string          // by responder: the reason of its last failed answer
	tried      map[string]time.Time       // by certificate: when it was last asked about
	failed     map[string]bool            // by certificate: its last question failed
	seen       map[string]time.Time       // by certificate: when this process first listed it in use
	counted    bool                       // the records' gap after an upgrade was said
}

func (s *recheckState) resp(name string) *responderState {
	if s.responders == nil {
		s.responders = map[string]*responderState{}
	}
	r := s.responders[name]
	if r == nil {
		r = &responderState{}
		s.responders[name] = r
	}
	return r
}

// admit says whether a question may go now, and counts it open. Until a
// responder has answered for an issuer since its last failure it is asked one
// question at a time; after recheckFailsMax failures in a row, one question at
// each backoff. With shared, another responder has certificates waiting and
// this one keeps to recheckShared open. Asking stamps the certificate, so the
// next pass starts with those that have waited longest.
func (s *recheckState) admit(j *recheckJob, now time.Time, shared bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.resp(j.group)
	if shared && s.openBy[j.responder] >= recheckShared {
		return false
	}
	switch {
	case r.fails >= recheckFailsMax:
		if r.open > 0 || now.Before(r.next) {
			return false
		}
		r.next = now.Add(backoff(r.fails + 1))
	case !r.confirmed && r.open > 0:
		return false
	}
	r.open++
	r.probed = now
	if s.openBy == nil {
		s.openBy = map[string]int{}
	}
	s.openBy[j.responder]++
	if s.tried == nil {
		s.tried = map[string]time.Time{}
	}
	s.tried[j.rec.Key] = now
	return true
}

// done records how a question ended.
func (s *recheckState) done(j *recheckJob, failed bool, why string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.resp(j.group)
	r.open--
	s.openBy[j.responder]--
	if s.failed == nil {
		s.failed = map[string]bool{}
	}
	s.failed[j.rec.Key] = failed
	if !failed {
		r.fails, r.confirmed = 0, true
		delete(s.why, j.responder) // an old failure is not today's reason
		return
	}
	r.fails++
	r.confirmed = false
	if s.why == nil {
		s.why = map[string]string{}
	}
	s.why[j.responder] = why
	if r.fails >= recheckFailsMax && r.next.Before(now) {
		r.next = now.Add(backoff(r.fails))
	}
}

// release gives back the place admit took, for a question that was not asked
// to its end: the streak of failures is as it was.
func (s *recheckState) release(j *recheckJob) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resp(j.group).open--
	s.openBy[j.responder]--
}

// wait is how long until one of the waiting groups may be asked, or zero.
func (s *recheckState) wait(groups map[string]bool, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	var w time.Duration
	for n := range groups {
		r := s.resp(n)
		if r.fails >= recheckFailsMax && r.next.After(now) {
			if d := r.next.Sub(now); w == 0 || d < w {
				w = d
			}
		}
	}
	return w
}

// order is what a round sorts by: whether the last question failed, and when
// the certificate was last asked about (never: the zero time).
func (s *recheckState) order(key string) (failed bool, tried time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed[key], s.tried[key]
}

// see notes that a certificate is in use, and the first time this process did.
func (s *recheckState) see(key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if _, ok := s.seen[key]; !ok {
		s.seen[key] = now
	}
}

// touch notes that a certificate got an answer with no question to a responder.
func (s *recheckState) touch(key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tried == nil {
		s.tried = map[string]time.Time{}
	}
	s.tried[key] = now
}

// forget drops what is remembered of every certificate not in keep.
func (s *recheckState) forget(keep map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.tried {
		if !keep[k] {
			delete(s.tried, k)
		}
	}
	for k := range s.failed {
		if !keep[k] {
			delete(s.failed, k)
		}
	}
	for k := range s.seen {
		if !keep[k] {
			delete(s.seen, k)
		}
	}
}

// oldestAsked is the oldest time a job's certificate was asked about: its own
// question, or the last question its group got while the group is failing (a
// responder in back-off is asked one question at a time, and that is the
// re-check running); for one not asked yet, when it was first seen.
func (s *recheckState) oldestAsked(jobs []*recheckJob) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	var oldest time.Time
	for i, j := range jobs {
		t, ok := s.tried[j.rec.Key]
		if !ok {
			t = s.seen[j.rec.Key]
		}
		if g := s.responders[j.group]; g != nil && g.fails > 0 && g.probed.After(t) {
			t = g.probed
		}
		if i == 0 || t.Before(oldest) {
			oldest = t
		}
	}
	return oldest
}

func (s *recheckState) reason(responder string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.why[responder]
}

// rate is how many questions a second a pass of n certificates asks at: n
// within half the interval, held between recheckMinRate and recheckMaxRate.
func recheckRate(n int, interval time.Duration) float64 {
	r := float64(n) / (interval.Seconds() / 2)
	return min(max(r, recheckMinRate), recheckMaxRate)
}

func (b *Broker) recheckSleepFor(ctx context.Context, d time.Duration) error {
	if b.recheckSleep != nil {
		return b.recheckSleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// certInUse says whether something still relies on the certificate: a held
// connection, a live context or an unspent token. An error is no answer: the
// record is neither asked about nor deleted.
func (b *Broker) certInUse(ctx context.Context, key string) (bool, error) {
	if b.Conns != nil && b.Conns.HoldsCert(key) {
		return true, nil
	}
	rctx, cancel := context.WithTimeout(ctx, holdTimeout)
	defer cancel()
	refs, err := b.Store.ContextsByCert(rctx, key)
	if err != nil {
		return false, err
	}
	if len(refs) > 0 {
		return true, nil
	}
	toks, err := b.Store.TokensByCert(rctx, key)
	if err != nil {
		return false, err
	}
	return len(toks) > 0, nil
}

type jobState int

const (
	jobWaiting  jobState = iota // not asked yet, or cut off
	jobFailed                   // asked, and the responder gave no usable answer
	jobAnswered                 // an answer, or a list's
)

// recheckJob is one certificate to ask about.
type recheckJob struct {
	rec       store.CertRecord
	leaf, iss *x509.Certificate
	responder string
	group     string // responder and the issuer's key: what a run of failures belongs to
	state     jobState
	asked     bool
	res       certstatus.Result
}

// RecheckPass is one pass over the certificates in use (decision 33, amended
// 2027-01). interval is certificate_status.refresh_interval. It returns when
// every certificate is answered, or after about interval, or when ctx ends.
// An error is the store not answering the listing; the pass asked nothing.
func (b *Broker) RecheckPass(ctx context.Context, interval time.Duration) (rep RecheckReport, err error) {
	rc, ok := b.CertStatus.(Rechecker)
	if b.CertRecs == nil || !ok {
		rep.Complete = true
		return rep, nil
	}
	start := b.Now()
	defer func() { rep.Took = b.Now().Sub(start) }()
	lctx, cancel := context.WithTimeout(ctx, holdTimeout)
	recs, err := b.CertRecs.ListCertRecords(lctx)
	cancel()
	if err != nil {
		return rep, err
	}
	rep.Records = len(recs)
	b.sayUnrecorded(ctx, recs)

	var jobs []*recheckJob
	complete := true
	gone := map[string]bool{} // in no use: forgotten below
	for _, r := range recs {
		inUse, err := b.certInUse(ctx, r.Key)
		if err != nil {
			rep.Unreadable++
			complete = false
			continue
		}
		if !inUse {
			gone[r.Key] = true
			b.dropCertRecord(ctx, r, start, &rep)
			continue
		}
		rep.InUse++
		leaf, iss, why := openedCert(r)
		if why != "" {
			rep.Unreadable++
			complete = false
			b.sayOnce("recheck unopened "+r.Key, time.Hour, "broker: certificate status: a record of a certificate in use "+
				"(%s) %s, so port49 cannot ask about it; its sessions go on. To end them now: port49 revoke --cert",
				printsafe.Line(r.Key, 200), why)
			continue
		}
		if r.Stale {
			_ = b.CertRecs.SwapCertRecord(ctx, r)
		}
		if !leaf.NotAfter.After(start) {
			continue // a responder need not know a certificate past its end
		}
		resp := rc.ResponderOf(leaf)
		if resp == "" {
			continue // no responder covers it: nothing to ask
		}
		b.recheck.see(r.Key, start)
		jobs = append(jobs, &recheckJob{rec: r, leaf: leaf, iss: iss, responder: resp, group: resp + "\x00" + string(iss.RawSubjectPublicKeyInfo)})
	}
	keep := make(map[string]bool, len(recs))
	for _, r := range recs {
		keep[r.Key] = !gone[r.Key]
	}
	b.recheck.forget(keep)
	b.askAll(ctx, rc, jobs, interval, start, &rep)
	b.setOldestAsked(jobs)
	for _, j := range jobs {
		if j.state != jobAnswered {
			complete = false
		}
	}
	rep.Complete = complete && ctx.Err() == nil
	if ctx.Err() == nil {
		b.sayRecheck(jobs)
	}
	return rep, nil
}

// setOldestAsked sets the gauge the stale alert reads: the oldest time a
// certificate in use was asked about, and now when none is in use. A responder
// that is down still gets its questions, so that alone does not age it (the
// unavailable alert is for that); it ages when the re-check itself stops.
func (b *Broker) setOldestAsked(jobs []*recheckJob) {
	if b.Metrics == nil {
		return
	}
	at := b.Now()
	if len(jobs) > 0 {
		at = b.recheck.oldestAsked(jobs)
	}
	b.Metrics.CertStatusRecheckOldestAsked.WithLabelValues().Set(float64(at.Unix()))
}

// openedCert is a record's certificates, or why it is not one to use: it did
// not open, is not the certificate its key names, or its issuer did not sign it.
func openedCert(r store.CertRecord) (leaf, iss *x509.Certificate, why string) {
	if r.Unopened != nil || len(r.Leaf) == 0 || len(r.Issuer) == 0 {
		return nil, nil, "does not open"
	}
	leaf, err := x509.ParseCertificate(r.Leaf)
	if err != nil {
		return nil, nil, "does not hold a certificate"
	}
	iss, err = x509.ParseCertificate(r.Issuer)
	if err != nil {
		return nil, nil, "does not hold a certificate"
	}
	if certRecordKey(leaf) != r.Key {
		return nil, nil, "is kept under another certificate's name"
	}
	if !leaf.Equal(iss) && leaf.CheckSignatureFrom(iss) != nil {
		return nil, nil, "names an issuer that did not sign it"
	}
	return leaf, iss, ""
}

// dropCertRecord deletes a record nothing holds once it is older than
// recheckKeepFor, and only if it has not been written since it was read: a
// token being issued for it writes it first, and that write stands.
func (b *Broker) dropCertRecord(ctx context.Context, r store.CertRecord, now time.Time, rep *RecheckReport) {
	if now.Sub(r.WrittenAt) <= recheckKeepFor && !r.WrittenAt.IsZero() {
		return
	}
	dctx, cancel := context.WithTimeout(ctx, holdTimeout)
	defer cancel()
	switch err := b.CertRecs.DeleteCertRecord(dctx, r.Key, r.Version); {
	case err == nil:
		rep.Deleted++
	case errors.Is(err, store.ErrConflict):
	default:
		b.sayOnce("recheck delete", time.Hour, "broker: certificate status: deleting an old record failed (%s); the next pass tries again",
			printsafe.Line(err.Error(), 300))
	}
}

// askAll asks about every job. A list in force that covers a certificate
// answers first and touches no responder's state. The others are asked at the
// pass's rate and open limit, those that have waited longest first; a group of
// a responder and an issuer that has not answered since its last failure is
// asked one question at a time, and after recheckFailsMax in a row one at each
// backoff. A job not answered is tried again, when its group is let through,
// until every one is answered or the pass has run for interval.
func (b *Broker) askAll(ctx context.Context, rc Rechecker, jobs []*recheckJob, interval time.Duration, start time.Time, rep *RecheckReport) {
	var open []*recheckJob
	for _, j := range jobs {
		if res, ok := rc.CoveredByCRL(j.leaf, j.iss); ok {
			j.state, j.res = jobAnswered, res
			b.recheck.touch(j.rec.Key, b.Now())
			b.recheckAnswer(j, res)
			continue
		}
		open = append(open, j)
	}
	if len(open) > 0 {
		b.askOpen(ctx, rc, open, jobs, interval, start)
	}
	for _, j := range jobs {
		if j.asked {
			rep.Asked++
		}
		switch {
		case j.state == jobFailed:
			rep.Failed++
		case j.state == jobAnswered && j.res.Verdict == certstatus.Good:
			rep.Good++
		case j.state == jobAnswered && j.res.Verdict == certstatus.Revoked && !j.res.Hold:
			rep.Revoked++
		}
	}
}

// askOpen asks about the jobs no list covers.
func (b *Broker) askOpen(ctx context.Context, rc Rechecker, jobs, all []*recheckJob, interval time.Duration, start time.Time) {
	gap := time.Duration(float64(time.Second) / recheckRate(len(jobs), interval))
	var wg sync.WaitGroup
	slots := make(chan struct{}, recheckMaxOpen)
	var resMu sync.Mutex
	for ctx.Err() == nil {
		var pending []*recheckJob
		responders := map[string]bool{}
		for _, j := range jobs {
			if j.state != jobAnswered {
				pending = append(pending, j)
				if b.recheck.wait(map[string]bool{j.group: true}, b.Now()) == 0 { // one in back-off waits for its turn, not for places
					responders[j.responder] = true
				}
			}
		}
		if len(pending) == 0 {
			return
		}
		// What failed last time goes last, and within each part those that
		// have waited longest go first, so one that always fails never takes
		// another's turn.
		tried := make(map[*recheckJob]time.Time, len(pending))
		failed := make(map[*recheckJob]bool, len(pending))
		for _, j := range pending {
			failed[j], tried[j] = b.recheck.order(j.rec.Key)
		}
		sort.SliceStable(pending, func(x, y int) bool {
			if fx, fy := failed[pending[x]], failed[pending[y]]; fx != fy {
				return fy // what failed last time goes after the rest
			}
			if tx, ty := tried[pending[x]], tried[pending[y]]; !tx.Equal(ty) {
				return tx.Before(ty)
			}
			return pending[x].rec.Key < pending[y].rec.Key
		})
		shared := len(responders) > 1
		waiting := map[string]bool{}
		launched := 0
		for _, j := range pending {
			if ctx.Err() != nil {
				break
			}
			if !b.recheck.admit(j, b.Now(), shared) {
				waiting[j.group] = true
				continue
			}
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				b.recheck.release(j)
				continue
			}
			launched++
			wg.Add(1)
			go func(j *recheckJob) {
				defer wg.Done()
				defer func() { <-slots }()
				qctx, cancel := context.WithTimeout(ctx, 3*holdTimeout)
				res := rc.Recheck(qctx, j.leaf, j.iss)
				cancel()
				if ctx.Err() != nil { // the pass ended: no answer, and no failure
					b.recheck.release(j)
					return
				}
				b.recheck.done(j, res.Failed, printsafe.Line(res.Detail, 200), b.Now())
				resMu.Lock()
				j.asked, j.res, j.state = true, res, jobAnswered
				if res.Failed {
					j.state = jobFailed
				}
				resMu.Unlock()
				b.recheckAnswer(j, res)
			}(j)
			if b.recheckSleepFor(ctx, gap) != nil {
				break
			}
		}
		wg.Wait()
		b.setOldestAsked(all)
		if b.Now().Sub(start) >= interval {
			return
		}
		if launched == 0 {
			// Every group left is in backoff: wait for the soonest.
			w := b.recheck.wait(waiting, b.Now())
			if w <= 0 {
				w = time.Second
			}
			w = min(w, interval-b.Now().Sub(start)) // the pass ends with its interval
			if b.recheckSleepFor(ctx, w) != nil {
				return
			}
		}
	}
}

// recheckAnswer acts on one answer: a revoked one is queued as a CRL's entry
// is. A hold, a failure and a certificate the responder does not know end
// nothing.
func (b *Broker) recheckAnswer(j *recheckJob, res certstatus.Result) {
	switch {
	case res.Failed:
	case res.Verdict == certstatus.Revoked && res.Hold:
		b.sayOnce("recheck hold "+j.rec.Key, time.Hour, "broker: certificate status: serial %s (%s) is on hold at its CA; its open "+
			"sessions go on, and it is refused at each new use. To end them now: port49 revoke --cert",
			j.leaf.SerialNumber.Text(16), printsafe.Line(j.leaf.Subject.String(), 120))
	case res.Verdict == certstatus.Revoked:
		b.enqueueRevoke(j.leaf.Issuer.String(), j.leaf.SerialNumber.Text(16), res.Source+" "+res.Name, false)
	}
}

// sayRecheck says, per responder and at most once in ten minutes, what it
// leaves unchecked and why, and which of its certificates it does not know.
func (b *Broker) sayRecheck(jobs []*recheckJob) {
	unchecked := map[string]int{}
	unknown := map[string]int{}
	detail := map[string]string{}
	for _, j := range jobs {
		switch {
		case j.state != jobAnswered:
			unchecked[j.responder]++
		case j.res.Verdict == certstatus.Unknown && j.asked:
			unknown[j.responder]++
			detail[j.responder] = j.res.Detail
		}
	}
	for r, n := range unchecked {
		name := printsafe.Line(r, 120)
		if why := b.recheck.reason(r); why != "" {
			b.sayOnce("recheck down "+r, 10*time.Minute, "broker: certificate status: %s gave no usable answer about %d certificates in "+
				"use (last reason: %s). Their sessions go on. Check the responder, its signing certificate and this host's clock. "+
				"To end one now: port49 revoke --cert", name, n, why)
			continue
		}
		b.sayOnce("recheck late "+r, time.Hour, "broker: certificate status: %d certificates in use at %s were not asked about in this "+
			"pass. Their sessions go on; the next pass continues where this one stopped. port49 asks at most %d a second, so a "+
			"round over all of them takes longer than refresh_interval when there are many", n, name, int(recheckMaxRate))
	}
	for r, n := range unknown {
		b.sayOnce("recheck unknown "+r, time.Hour, "broker: certificate status: %s did not give a status for %d certificates in use "+
			"(%s). Their sessions go on", printsafe.Line(r, 120), n, printsafe.Line(detail[r], 200))
	}
}

// sayUnrecorded says once how many certificates in use have no record yet:
// sessions from before the upgrade, which get one when their owner next asks
// for a token or runs port49 refresh.
func (b *Broker) sayUnrecorded(ctx context.Context, recs []store.CertRecord) {
	b.recheck.mu.Lock()
	if b.recheck.counted {
		b.recheck.mu.Unlock()
		return
	}
	b.recheck.counted = true
	b.recheck.mu.Unlock()
	have := map[string]bool{}
	for _, r := range recs {
		have[r.Key] = true
	}
	missing := map[string]bool{}
	sctx, cancel := context.WithTimeout(ctx, 3*holdTimeout)
	defer cancel()
	if b.ScanContexts == nil {
		return
	}
	if err := b.ScanContexts(sctx, func(_ store.ContextKey, c store.Context) {
		if c.Credential.Method == certMethod && c.Credential.Issuer != "" && c.Credential.Serial != "" &&
			!b.Issuer.Signs(c.Credential.Issuer) { // port49's own certificates are never asked about
			if k := store.CertKey(c.Credential.Issuer, c.Credential.Serial); !have[k] {
				missing[k] = true
			}
		}
	}); err != nil || len(missing) == 0 {
		return
	}
	b.logf("broker: certificate status: %d certificates in use have no record yet, so port49 cannot ask their CA about them. "+
		"They get one when their owner next asks for a token or runs `port49 refresh`; until then a revocation ends their "+
		"sessions as before (at their end, or at the next use). To end one now: port49 revoke --cert", len(missing))
}

// RunRecheck runs the pass at once and then every interval, counted from the
// start of one pass to the start of the next, until ctx ends. A pass ends at
// interval; with more certificates than 10 a second allows in that time, the
// next continues with those that have waited longest. With no OCSP the loop is
// not started.
func (b *Broker) RunRecheck(ctx context.Context, interval time.Duration) {
	if b.CertRecs == nil {
		return
	}
	if _, ok := b.CertStatus.(Rechecker); !ok {
		return
	}
	if b.Metrics != nil {
		b.Metrics.CertStatusRecheckInterval.WithLabelValues().Set(interval.Seconds())
		// Aged from the start, so a loop that never asks shows on the alert.
		b.Metrics.CertStatusRecheckOldestAsked.WithLabelValues().Set(float64(b.Now().Unix()))
	}
	for ctx.Err() == nil {
		began := b.Now()
		_, err := b.RecheckPass(ctx, interval)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			b.sayOnce("recheck list", 10*time.Minute, "broker: certificate status: the certificates in use could not be read (%s); "+
				"sessions go on and the next pass tries again", printsafe.Line(err.Error(), 300))
		}
		if wait := interval - b.Now().Sub(began); wait > 0 {
			if b.recheckSleepFor(ctx, wait) != nil {
				return
			}
		}
	}
}

// OnOCSPRevoked queues a certificate an OCSP answer named revoked, whichever
// question brought the answer: one a request waited on, a background refresh
// of a kept answer, or the pass. It is certstatus.Checker.OnOCSPRevoked's
// callback. A revoked intermediate is named too; no session holds its serial,
// so the queue passes it over.
func (b *Broker) OnOCSPRevoked(cert *x509.Certificate, res certstatus.Result) {
	b.enqueueRevoke(cert.Issuer.String(), cert.SerialNumber.Text(16), res.Source+" "+res.Name, false)
}
