package port49d

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// grantRemindEvery is how often a missing grant is said again while it lasts,
// as an outage is (outageSayer).
const grantRemindEvery = 10 * time.Minute

// grantCheck is port49d's check of the reads that close nothing (spec §13,
// decision 35, grants checked without closing; issue #236): the lookup
// families and the policy blobs. A refusal fails only some requests, so it is
// said and counted, and it never closes a listener.
type grantCheck struct {
	// check returns the grants the role is refused: nil when etcd answers every
	// read, an error when it could not tell.
	check func(context.Context) ([]etcdstore.Grant, error)
	state *writeState
	out   io.Writer
	now   func() time.Time

	since map[string]time.Time // the first check that found each key refused
	said  map[string]time.Time // when each was last said
}

func newGrantCheck(check func(context.Context) ([]etcdstore.Grant, error), state *writeState, out io.Writer) *grantCheck {
	return &grantCheck{check: check, state: state, out: out, now: time.Now,
		since: map[string]time.Time{}, said: map[string]time.Time{}}
}

// once runs the check within timeout. An answer sets the count and says what
// changed. Any error, a timeout or an outage included, changes nothing: a
// store that did not answer is the health checks' to judge.
func (g *grantCheck) once(ctx context.Context, timeout time.Duration) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	refused, err := g.check(cctx)
	if err != nil || ctx.Err() != nil {
		return
	}
	now := g.now()
	had := len(g.since)
	refusedNow := map[string]bool{}
	for _, gr := range refused {
		refusedNow[gr.Key] = true
		first, known := g.since[gr.Key]
		switch {
		case !known:
			g.since[gr.Key] = now
			g.said[gr.Key] = now
			fmt.Fprintln(g.out, grantLine(gr, time.Time{}))
		case now.Sub(g.said[gr.Key]) >= grantRemindEvery:
			g.said[gr.Key] = now
			fmt.Fprintln(g.out, grantLine(gr, first))
		}
	}
	for key := range g.since {
		if !refusedNow[key] {
			delete(g.since, key)
			delete(g.said, key)
		}
	}
	g.state.setMissing(len(refused))
	if had > 0 && len(refused) == 0 {
		fmt.Fprintln(g.out, "port49d: store: etcd answers every read port49d checks again.")
	}
}

// grantLine says one refused read: what it breaks, that port49d stays open,
// and the command that grants it. since is the zero time on the first saying.
func grantLine(g etcdstore.Grant, since time.Time) string {
	line := fmt.Sprintf("port49d: store: etcd refuses port49d's role reading %s. port49d keeps its listeners open. %s "+
		"port49d will not start again until this is fixed. Run: %s", g.Key, grantImpact(g.Key), etcdstore.GrantLine(g))
	if !since.IsZero() {
		line += "; still refused since " + since.UTC().Format(time.RFC3339)
	}
	return line
}

// grantImpact says what a refused read of the family g.Key is in breaks.
func grantImpact(key string) string {
	const lookup = "Logins work, but a login repeated with the same token gets ERROR for tokens "
	switch {
	case strings.HasSuffix(key, "/ic/"):
		return lookup + "tied to a certificate. A job on a certificate repeats it on every login after its first, so those jobs fail."
	case strings.HasSuffix(key, "/is/"):
		return lookup + "from a sign-in."
	case strings.HasSuffix(key, "/ip/"):
		return lookup + "with no certificate and no sign-in."
	case strings.HasSuffix(key, "/b/"):
		return "Logins work, but commands fail in sessions whose policy this port49d has not loaded yet, for example after a policy change."
	}
	return "Some requests fail."
}
