package port49d

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/secretref"
)

// compareHave is what port49d has now, and how it came to have it: the policy in force, and for a list from the service the
// list in force, which a reload judges the next one against.
type compareHave struct {
	old *policy.Policy
	// inForce is the list from the service that port49d took last, nil with an inventory file.
	inForce *inventory.Published
	// wentBack is the sequence that the service's fell back to or below (readWentBack), 0 for none.
	wentBack int64
	// firstFile is set for the first list from the service after an inventory file, as a reload sees it (reloader.onFile).
	firstFile bool
	// unlimited is set where port49d takes the first list after the file with none of a reload's limits: it has no record of its last run to
	// judge the list against.
	unlimited bool
	// unsure are reasons the next start may not use the policy that this compares with.
	unsure []string
}

// compareJudged is what port49d's reload says of a list from the service.
type compareJudged struct {
	pub  *inventory.Published
	next *policy.Policy
	// already is that port49d has exactly this list in force: a reload confirms such a list and changes nothing.
	already bool
	// refusal is why a reload would not take the list; nil if it would. limit is the part of it that is the reload's own limits on a
	// list that opened and parsed: the first list after a file has none.
	refusal error
	// limit is what a reload's limits would have refused, where this list is taken without them.
	limit error
	taken keyChangesTaken
	// unchecked is the keys of the policy that come from an environment variable: only the running port49d knows if it is set.
	unchecked []string
}

// judgeCompare gives the list raw to the code a reload runs on a list from the service: openDocument (its date, and whether it
// is later than the one in force) and judgeList (the policy in force over the new devices, the limit on removed devices, and
// the limits on changed keys, transports and addresses). It reads no key and writes nothing (reloader.dry). What a reload does
// after these, put the device keys in force, is the one step it doesn't take.
func judgeCompare(cfg config.Config, have compareHave, keys []ed25519.PublicKey, raw []byte, now time.Time) compareJudged {
	r := newReloader(cfg, policy.NewLive(have.old), decision.NewJSONLines(io.Discard), nil,
		metrics.New(prometheus.NewRegistry()), func() time.Time { return now })
	r.dry, r.onFile = true, have.firstFile
	r.verifyKeys.Store(&keys)
	if p := have.inForce; p != nil {
		r.inForce, r.seq, r.inForceAt, r.latestRaw = bundle.ETag(p.Raw), p.Doc.Sequence, p.Doc.PublishedAt, p.Raw
		r.docPolicy = p.Doc.PolicySHA256
		r.wentBack = have.wentBack
	}
	var j compareJudged
	if p := have.inForce; p != nil && bundle.ETag(raw) == bundle.ETag(p.Raw) {
		// A reload never judges the list it has: it sees the same ETag and confirms it.
		j.pub, j.next, j.already = p, have.old, true
		return j
	}
	pub, err := r.openDocument(raw)
	j.pub = pub
	if err != nil {
		j.refusal = err
		return j
	}
	j.next, j.taken, j.refusal = r.judgeList(have.old, pub, r.approvedFor(pub))
	if j.next != nil && j.refusal != nil && have.unlimited {
		// The first list after a file with no record of the last run is taken at the start, with none of a reload's limits.
		j.limit, j.refusal = j.refusal, nil
	}
	if j.refusal == nil {
		// A reload then puts the policy's TACACS+ keys in force (keys.build) and refuses the list if one can't be read. They are the
		// policy's, not the list's, but this server may lack one the running port49d holds. Look for each; read none.
		res := secretref.NewChecking()
		if errs := newLiveKeys(res, cfg.KeySecretRefs).check(j.next); len(errs) > 0 {
			j.refusal = fmt.Errorf("a TACACS+ "+"key the policy names can't be read on this server, and port49d reads them when it takes a list: %w. "+
				"Put the file where the policy's secret_ref says, readable by the user port49d runs as", errs[0])
		}
		j.unchecked = res.Unchecked()
	}
	return j
}
