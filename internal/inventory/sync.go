package inventory

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/fence"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
	"github.com/blanketfish/port49/internal/sot"
)

// Outcomes of a sync.
const (
	OutcomePublished = "published"
	OutcomeUnchanged = "unchanged"
	OutcomeRefused   = "refused"
	OutcomeFailed    = "failed"
)

// Result is what one sync did: the API's answer to POST /v1/sync, and what
// the service says.
type Result struct {
	Outcome     string              `json:"outcome"`
	Sequence    int64               `json:"sequence"`
	Bundle      string              `json:"bundle,omitempty"`
	Summary     string              `json:"summary,omitempty"`
	Changes     []bundle.Change     `json:"changes,omitempty"`
	Quarantined []QuarantinedDevice `json:"quarantined,omitempty"`
	// LeftOut is each device that is not in the bundle, with why.
	LeftOut []string `json:"left_out,omitempty"`
	// WithoutAddress is each device that is in the bundle with no address, so it can never log in.
	WithoutAddress []string `json:"without_address,omitempty"`
	// LeftOutSummary is one line for each source and reason, over both lists.
	LeftOutSummary []string `json:"left_out_summary,omitempty"`
	// Duplicates is a line for each record whose name or address another record has too, for a sync refused over them.
	Duplicates []string `json:"duplicates,omitempty"`
	// LostDevices is a line for each device served until this bundle, at most maxLostNamed.
	LostDevices []string `json:"lost_devices,omitempty"`
	// NoAccess is the devices that nobody can log in to any more: no scope with a grant selects them now, and one did
	// before (spec §10, decision 75).
	NoAccess []string `json:"no_access,omitempty"`
	groups   []unserved
	// Generic is each platform the service's policy has no adapter for, with
	// how many devices it serves with the generic one (spec §8, §10).
	Generic []GenericPlatform `json:"generic,omitempty"`
	Reason  string            `json:"reason,omitempty"`
	// Held is each change of a key, transport or address this sync held back, HeldID what allows them, and HeldSummary the line
	// about them (spec §10, "Held changes").
	Held []HeldChange `json:"held,omitempty"`
	// HeldSources is the source that gives each device of Held now, so that a command can say where to undo it.
	HeldSources map[string]string `json:"held_sources,omitempty"`
	// Sources is each source that port49-inventory.yaml names, while something waits: a device can wait under a source that it no longer names,
	// where nobody can undo anything.
	Sources []string `json:"sources,omitempty"`
	HeldID  string   `json:"approve_id,omitempty"`
	// HeldSummary is the line for the log. It is not in the answer: each command words it with its own name.
	HeldSummary string `json:"-"`
	// RemovalLimit is the share of a source's devices that may go without approval, SourceDevices how many devices each source has in
	// the list in force, ChangeLimit how many devices may change their key, transport or address in an hour, and ChangeCountLost that
	// the count of the last hour is lost: they let a command say why what waits waits.
	RemovalLimit  int            `json:"removal_limit,omitempty"`
	SourceDevices map[string]int `json:"source_devices,omitempty"`
	// RemovalHours is for each source the removals of the last hour that port49 counts: how many would be gone, how many are gone already, and the
	// size of the source when the hour began.
	RemovalHours map[string]HourCount `json:"removal_hour,omitempty"`
	// LossHours is the same for the devices that lost an attribute that a scope or a key group names, which have a count of their own.
	LossHours       map[string]HourCount `json:"loss_hour,omitempty"`
	ChangeLimit     int                  `json:"change_limit"`
	ChangeCountLost bool                 `json:"change_count_lost,omitempty"`
	// HeldRemovals is each device that the sources no longer keep in service and that port49 keeps until someone approves. HeldID is
	// the ID of both lists.
	HeldRemovals []HeldRemoval `json:"held_removals,omitempty"`
	// ApprovedRemovals is the removals that an approval let through, and Back the devices it named that the sources have in service again.
	ApprovedRemovals []HeldRemoval `json:"approved_removals,omitempty"`
	Back             []string      `json:"back,omitempty"`
	// Approval is what an approval did, and is set by Approve only: ApprovalDone when it let something through or found a named device
	// back in service, ApprovalGone when every device of its list is gone or back, so there was nothing left to approve, and
	// ApprovalChanged when a device of its list still waits, since its record is another one than the list showed. Approving is the ID
	// of the list and ApprovingDevices how many devices it had.
	Approval         string `json:"approval,omitempty"`
	Approving        string `json:"approving,omitempty"`
	ApprovingDevices int    `json:"approving_devices,omitempty"`
	// Claims is each address that port49 keeps for a held device, though another one has it in the sources now, and ClaimsSummary the
	// line about them.
	Claims        []AddressClaim `json:"claimed_addresses,omitempty"`
	ClaimsSummary string         `json:"-"`
	// StillHeld is each device whose change an operator allowed and that is held all the same, AllowWith the ones to allow together
	// with them, and StillHeldSummary the line that says so.
	StillHeld        []string `json:"still_held,omitempty"`
	AllowWith        []string `json:"allow_with,omitempty"`
	StillHeldSummary string   `json:"-"`
	// Allowed is each change an operator let through with this sync, and Released a line for each device that could not
	// be held any longer.
	Allowed  []HeldChange `json:"allowed,omitempty"`
	Released []string     `json:"released,omitempty"`
	// KeysReplaced is the line about held devices that the policy gives another key than the one they were held on.
	KeysReplaced string `json:"keys_replaced,omitempty"`
	// Unread is each source this sync has no answer from, whose devices are the ones from before: published before the service
	// started, or last read since.
	Unread []UnreadSource `json:"unread_sources,omitempty"`
	// SourceNotes is what the sources would say in a sync that they have not said before, in a dry run only.
	SourceNotes []string `json:"source_notes,omitempty"`
	// ConfigChanged is the line of a dry run that read an edited port49-inventory.yaml: the service goes on with the file it started with.
	ConfigChanged string `json:"config_changed,omitempty"`
	// ConfigEdited is that the file differs from the one the service started with: a list that this dry run shows can't be approved yet.
	ConfigEdited bool `json:"config_edited,omitempty"`
	// DryRun is whether this is what a sync would do: nothing was published.
	DryRun bool `json:"dry_run,omitempty"`
	// Filters is a line for each source that reads by tag, saying which tag is in force. Only a dry run has them.
	Filters []string `json:"filters,omitempty"`
	// nothingRead is whether every read of this sync failed, though it went on with the devices published before.
	nothingRead bool
	// faults is each source that failed in this sync, though it answered since the start, or that ended it. sourced is whether
	// the sync failed because of its sources.
	faults  []fault
	sourced bool
	// same is the Reason without what may come and go while it is the same refusal, "" if that is all of it.
	same string
	// refusedBy is the sources to read again for a refusal: the ones whose devices share a name or an address, or every one.
	refusedBy []string
}

// QuarantinedDevice is a device the service's policy quarantines in the
// bundle it published (spec §10): each port49d quarantines it again against
// its own policy (spec §13, decision 29).
type QuarantinedDevice struct {
	Device   string `json:"device"`
	Platform string `json:"platform"`
	Cause    string `json:"cause"`
}

// GenericPlatform is a platform no adapter in the service's policy renders:
// its devices are admitted and served by the set's generic adapter, priv-lvl
// only (spec §8, "Unknown platforms"), which spec §10 says is never silent.
type GenericPlatform struct {
	Platform string `json:"platform"`
	Devices  int    `json:"devices"`
}

// Line is what such a platform's devices get and what to do about it, as the service's log and `port49 inventory sync`
// say it. It begins as port49d's own line does.
func (g GenericPlatform) Line() string {
	define := "define it under platforms: in the policy"
	if !sot.PlatformNameShape.MatchString(g.Platform) {
		// The policy names a platform ^[a-z][a-z0-9_]*$, and most slugs are hyphenated: the hint must not lead to a
		// policy that doesn't load (pre-flight M5).
		define = "define a platform of its own under platforms: in the policy, named with lowercase letters, digits and _, " +
			"and translate it to that name"
	}
	return platform.Unknown(g.Platform, g.Devices) + "If it is another name for a platform port49 has (`port49 platform list` " +
		"shows them), translate it under platform_aliases in port49-inventory.yaml and restart port49-inventory, or correct it in a source of type file. " +
		"If not, " + define
}

// genericIn is every generic platform in p, by name.
func genericIn(p *policy.Policy) []GenericPlatform {
	count := map[string]int{}
	for _, d := range p.Devices() {
		if p.PlatformSource(d.Platform) == "generic" {
			count[d.Platform]++
		}
	}
	out := make([]GenericPlatform, 0, len(count))
	for name, n := range count {
		out = append(out, GenericPlatform{Platform: name, Devices: n})
	}
	slices.SortFunc(out, func(a, b GenericPlatform) int { return strings.Compare(a.Platform, b.Platform) })
	return out
}

// Syncer runs one sync at a time: every source, merged and validated, parsed
// against the service's policy, bounded against the bundle published, and,
// when it changed, published — sealed, kept in State, mirrored. A trigger
// that arrives during a sync waits for it and then runs its own.
type Syncer struct {
	Sources []Source
	// FilterLines is what each source reads by tag (SourceConfig.TagLines), for a dry run to say.
	FilterLines []string
	// MaxRemovedPercent is the share of any source's devices that may go without approval, and of the devices of a source that left the
	// configuration. The sync allows no free device (bundle.OverLimit with oneFree false): it runs unattended against the bundle it last
	// published, so one device per sync would drain a fleet.
	MaxRemovedPercent int
	// MaxConnectionChanges is how many devices may get another key, transport or address in an hour; more are held.
	MaxConnectionChanges int
	// Reread reads port49-inventory.yaml again for a dry run, which shows what the file says now: nil where the file is not read again.
	Reread     func() (Reread, error)
	PolicyFile string
	// policyRead is the hash of the policy file the last sync read, and policyLook the one PolicyChanged saw last.
	policyRead atomic.Value
	policyLook string
	Key        ed25519.PrivateKey
	// VerifyKeys are the further keys the service's own state and mirror
	// are read against: through a signing-key rotation, the old key's
	// (pre-flight M6). Its own key's public half is always among them.
	VerifyKeys []ed25519.PublicKey
	// Timeout bounds one sync (sync_timeout; pre-flight minor 10); zero is 5m.
	Timeout time.Duration
	// Intervals is each source's interval, and RetryEvery how soon Retry reads one again after a failure or a
	// refusal; zero is 5m.
	Intervals  map[string]time.Duration
	RetryEvery time.Duration
	State      State
	Metrics    *Metrics
	Now        func() time.Time
	Log        io.Writer

	mu sync.Mutex
	// spent is, for a list's ID, the devices that an approval of it has dealt with: gone, or let through. The list shows what is left of it,
	// so that a second approval is told that nothing waits before a person is asked for a touch. A restart forgets it, and the second
	// approval then reaches the service, which says that the devices are gone.
	spent   map[string]map[string]bool
	spentMu sync.Mutex // not mu: Waiting never waits for a sync
	current atomic.Pointer[Published]
	// said is the last refusal, or failure that is no source's, said, so each is said once.
	said string
	// failing is each source whose last fetch failed, and why, as last said but for localAddr: another source that works must not
	// clear the gauge or hide the line.
	failing map[string]string
	// emptied is each source whose last answer had no device although port49 has some of it: what the others give now is not its.
	emptied map[string]bool
	// refusedBy is the sources to read again for a refusal in force, and unsourced is a failure or a refusal in force that no
	// configured source can mend. read is when each source's last read ended, and tried when the last sync did.
	refusedBy []string
	unsourced bool
	read      map[string]time.Time
	tried     time.Time
	// unasked is each source a sync didn't ask, because another one had used up the time.
	unasked map[string]bool
	// notBefore is until when each source asks to be left alone (Retry-After), at most maxWait from its answer.
	notBefore map[string]time.Time
	// mirrorMu guards the mirror's bookkeeping, never a read or write of it:
	// mirrorOut is closed when the read or write last started returns, nil
	// once it has, and mirrorAbandoned is set once it passed its deadline;
	// mirrorSaid is the last mirror fault said, so each is said once.
	// mirrorDeadline bounds one read or write; zero is 10s.
	mirrorMu        sync.Mutex
	mirrorOut       chan struct{}
	mirrorAbandoned bool
	mirrorSaid      string
	mirrorDeadline  time.Duration
	// leftOutSaid is the devices port49 can't serve as last said, by source
	// and reason, so each set is said when it changes (unserved.keys).
	leftOutSaid map[string][]string
	// fetched is each source's latest fetch, which a sync of another source
	// merges with (spec §10: each source on its own interval).
	fetched map[string]admission.Inventory
	// readAt is when each of those fetches began. lastRead is source_reads.json: when each source was last read for what is
	// published. unread is each source filled in from the bundle in force, and mayFill, noChanges and startedAt are what
	// judgeStart decided, once judged is set. readsSaid is whether a failure to write the file was said.
	readAt, lastRead  map[string]time.Time
	unread            map[string]*unread
	mayFill           map[string]bool
	judged, noChanges bool
	startedAt         time.Time
	readsSaid         bool
	// out is each source whose last fetch the sync it ran in stopped
	// waiting for, by name, until that call returns. Guarded by mu.
	out map[string]*fetchOut
	// changes is connection_changes.json, nil before it is read, and changesSum the hash of what the file holds. heldSaid is
	// the ID of the held list last said. dry is a copy that publishes nothing (Preview).
	changes *changeState
	// shown is changes as the last sync or Restore left it: what Waiting reads while a sync holds mu.
	shown      atomic.Pointer[changeState]
	changesSum [32]byte
	heldSaid   string
	claimsSaid []AddressClaim // as last logged
	dry        bool
	// goesOn is, in such a copy, each source a sync could do without.
	goesOn map[string]bool
	// genericSaid is the generic platforms as last said, so each is said
	// when it changes.
	genericSaid string
}

// maxPolicy bounds the service's read of its policy copy, as port49d bounds
// its own.
const maxPolicy = 1 << 20

// readPolicy reads the service's policy copy behind the write fence, as
// port49d reads its own (final review Minor 1): whoever can write it decides
// what the service's bound refuses.
func readPolicy(path string) ([]byte, error) { return fence.Read(path, maxPolicy, "policy file") }

// CheckPolicy is the sync's refusals of the policy file itself, with inv as the devices.
func CheckPolicy(path string, inv admission.Inventory) error {
	raw, err := readPolicy(path)
	if err != nil {
		return err
	}
	_, err = bundle.Parse(raw, inv, policy.Env{})
	return err
}

func policyHash(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

// PolicyChanged is whether the policy file holds another policy than the last sync read, and held it at the last look too: an
// edit that is still being written doesn't count. A file that can't be read is the next sync's to say. One caller at a time.
func (s *Syncer) PolicyChanged() bool {
	raw, err := readPolicy(s.PolicyFile)
	if err != nil {
		s.policyLook = ""
		return false
	}
	was := s.policyLook
	s.policyLook = policyHash(raw)
	return s.policyLook == was && s.policyLook != s.policyRead.Load()
}

// fetchGrace is how long a source has, once its sync's deadline passes, to
// return before it is abandoned (spec §10: every Fetch returns within
// sync_timeout). A variable for the tests.
var fetchGrace = 5 * time.Second

// timeout is one sync's bound: Timeout, or 5m.
func (s *Syncer) timeout() time.Duration {
	if s.Timeout == 0 {
		return 5 * time.Minute
	}
	return s.Timeout
}

// fetchOut is a fetch a sync stopped waiting for: done is closed when the
// call returns. abandoned is one that ran past sync_timeout and fetchGrace
// (port49_inventory_source_hung is 1); otherwise a shutdown or a client's
// hang-up cut its sync short. Guarded by mu.
type fetchOut struct {
	done      chan struct{}
	abandoned bool
}

// onTLS is the names of the devices prev holds on TLS, or held there until
// their field was emptied (TransportTLSUnconfirmed), whichever source each
// came from: a device that changes source was on TLS too. No bundle, no names.
func onTLS(prev *Published) map[string]bool {
	names := map[string]bool{}
	if prev == nil {
		return names
	}
	for _, d := range prev.Inv.Devices {
		if d.Transport == admission.TransportTLS || d.Transport == admission.TransportTLSUnconfirmed {
			names[d.Name] = true
		}
	}
	return names
}

// publishedFrom is the devices prev, the bundle in force, holds from source; none when there is no bundle.
func publishedFrom(prev *Published, source string) []admission.Device {
	if prev == nil {
		return nil
	}
	names := map[string]bool{}
	for _, name := range prev.Doc.Sources[source] {
		names[name] = true
	}
	var out []admission.Device
	for _, d := range prev.Inv.Devices {
		if names[d.Name] {
			out = append(out, d)
		}
	}
	return out
}

// fetch is src.Fetch under ctx, the sync's bounded context, returning
// within the bound and fetchGrace after it whatever src does (decision 31).
// A source that has not returned by then is abandoned: the sync fails, the
// source is marked hung until the call returns, and it is not asked again
// meanwhile, so a connector that ignores its context costs one goroutine,
// not one per sync. A sync that caller's end cuts short — a shutdown, a
// client's hang-up — stops waiting at once, without marking the source
// hung: the next fetch of it waits for that call within its own bound, and
// abandons it if it is still out at the end. A Confirmer is given the names
// prev, the bundle in force, holds for it just before the new call, after
// any call still out has returned, since that call's return replaces its
// baseline with what it read (final re-review N1). Called under mu.
func (s *Syncer) fetch(ctx, caller context.Context, src Source, prev *Published) (admission.Inventory, error) {
	name := src.Name()
	if o := s.out[name]; o != nil {
		if !o.abandoned {
			select {
			case <-o.done:
			case <-ctx.Done():
			}
		}
		select {
		case <-o.done:
			s.settle(name, o)
		default:
			switch {
			case o.abandoned:
				return admission.Inventory{}, errors.New("its fetch abandoned at an earlier sync has not returned; " +
					"it is not asked again until it does")
			case caller.Err() != nil:
				return admission.Inventory{}, caller.Err()
			}
			s.abandon(name, o)
			return admission.Inventory{}, fmt.Errorf("its fetch cut short at an earlier sync did not return within "+
				"sync_timeout (%s); it is abandoned, and asked again once it returns", s.timeout())
		}
	}
	type got struct {
		inv admission.Inventory
		err error
	}
	if c, ok := src.(Confirmer); ok && prev != nil {
		c.ConfirmAgainst(append([]string{}, prev.Doc.Sources[name]...))
	}
	if k, ok := src.(TLSKeeper); ok {
		k.WasOnTLS(onTLS(prev))
	}
	if k, ok := src.(PublishedKeeper); ok {
		k.LastPublished(publishedFrom(prev, name))
	}
	if k, ok := src.(FleetKeeper); ok {
		if prev != nil {
			k.PublishedAnywhere(prev.Inv.Devices, true)
		} else {
			k.PublishedAnywhere(nil, false)
		}
	}
	ch, done := make(chan got, 1), make(chan struct{})
	go func() {
		inv, err := src.Fetch(ctx)
		ch <- got{inv, err}
		close(done)
	}()
	select {
	case g := <-ch:
		if g.err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return g.inv, fmt.Errorf("did not finish within sync_timeout (%s): %w", s.timeout(), g.err)
		}
		return g.inv, g.err
	case <-ctx.Done():
	}
	if caller.Err() != nil {
		// No sync_timeout passed: not hung, and not waited for.
		s.track(name, &fetchOut{done: done})
		return admission.Inventory{}, caller.Err()
	}
	grace := time.NewTimer(fetchGrace)
	defer grace.Stop()
	select {
	case g := <-ch:
		// Deliberate: spec §10 abandons only a connector that has not
		// returned 5 s past the deadline, so a whole answer inside the grace
		// is used, and the sync may publish it past sync_timeout (review M4).
		if g.err != nil {
			return g.inv, fmt.Errorf("did not finish within sync_timeout (%s): %w", s.timeout(), g.err)
		}
		return g.inv, nil
	case <-grace.C:
	}
	o := &fetchOut{done: done}
	s.track(name, o)
	s.abandon(name, o)
	return admission.Inventory{}, fmt.Errorf("did not return within sync_timeout (%s) and %s after; it is abandoned, "+
		"and asked again once it returns", s.timeout(), fetchGrace)
}

// track keeps o as name's fetch out, and settles it when the call returns,
// whenever that is: the hung gauge falls then, or, when a sync is running
// then and holds mu, when that sync ends (at most sync_timeout and
// fetchGrace later); not at the source's next fetch, which may be an
// interval away (review I1; final review M4). Called under mu.
func (s *Syncer) track(name string, o *fetchOut) {
	if s.out == nil {
		s.out = map[string]*fetchOut{}
	}
	s.out[name] = o
	go func() {
		<-o.done
		s.mu.Lock()
		defer s.mu.Unlock()
		s.settle(name, o)
	}()
}

// abandon marks name's fetch out, o, hung. Called under mu.
func (s *Syncer) abandon(name string, o *fetchOut) {
	o.abandoned = true
	s.Metrics.SourceHung.WithLabelValues(name).Set(1)
}

// settle forgets o, name's fetch out, once it has returned, unless a later
// one has taken its place. Called under mu.
func (s *Syncer) settle(name string, o *fetchOut) {
	if s.out[name] != o {
		return
	}
	delete(s.out, name)
	if o.abandoned {
		s.Metrics.SourceHung.WithLabelValues(name).Set(0)
	}
}

// Current is the bundle published, or nil before the first.
func (s *Syncer) Current() *Published { return s.current.Load() }

// keys are every key the service reads its own state and mirror against.
func (s *Syncer) keys() []ed25519.PublicKey {
	return append([]ed25519.PublicKey{s.Key.Public().(ed25519.PublicKey)}, s.VerifyKeys...)
}

// Restore serves what the service last published, the newer of state_dir's
// copy and the mirror's, so a restart serves at once and continues the
// sequence (Decided 3). A state_dir copy that does not open, or a mirror copy
// that does not open while state_dir holds none, is an error, and the service
// does not start: passed over, it would start the sequence again at 1,
// unbounded, below the copy every port49d holds (review of Task 9, Important
// 1). Beside a good state_dir, a mirror that does not open is said and shows
// as mirror_behind. A copy that is not there at all is a fresh start.
//
// The mirror is read under its deadline (mirrorIO): one that hangs is passed
// over beside a good state_dir, as one that does not open is, and with
// state_dir empty stops the start, said, since it may hold the bundle every
// port49d holds (final review I3). ctx ending — a SIGTERM — ends the wait,
// and Restore returns ctx's error. It holds the sync lock, so it is safe
// beside a sync.
func (s *Syncer) Restore(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := s.keys()
	best, err := s.State.Latest(keys)
	if err != nil {
		// Open's and the fence's errors name the file and quote nothing in it.
		return fmt.Errorf("port49-inventory: state_dir %s holds a bundle the service cannot open: %s; the service "+
			"does not start below it: if a signing key was rotated, add the old key to verify_key_files; to start "+
			"fresh, move it aside", s.State.Dir, oneLine(err))
	}
	if s.State.MirrorDir != "" {
		// Behind until shown level, so a mirror that hangs shows at once.
		s.Metrics.MirrorBehind.Set(1)
		var m *Published
		err := s.mirrorIO(ctx, func() (err error) { m, err = s.State.Mirror(keys); return err })
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, errMirrorHung) && best != nil:
			fmt.Fprintf(s.Log, "port49-inventory: %s; serving state_dir's bundle %d\n", oneLine(err),
				best.Doc.Sequence)
		case err != nil && best != nil:
			// state_dir holds a good bundle: the mirror is a copy of it, not
			// the floor. Said, and mirror() below keeps mirror_behind 1 while
			// it cannot be brought level; WriteMirror's floor keeps a newer one.
			fmt.Fprintf(s.Log, "port49-inventory: mirror_dir %s holds a copy the service cannot open: %s; serving "+
				"state_dir's bundle %d\n", s.State.MirrorDir, oneLine(err), best.Doc.Sequence)
		case errors.Is(err, errMirrorHung):
			return fmt.Errorf("port49-inventory: %s, and state_dir %s holds no bundle: the mirror may hold the "+
				"bundle every port49d holds, and the service does not start below it: mend the mount, or, to "+
				"start fresh, move its copy aside", oneLine(err), s.State.Dir)
		case err != nil:
			return fmt.Errorf("port49-inventory: mirror_dir %s holds a bundle the service cannot open: %s; the "+
				"service does not start below it: if a signing key was rotated, add the old key to "+
				"verify_key_files; to start fresh, move it aside", s.State.MirrorDir, oneLine(err))
		case m != nil && (best == nil || m.Doc.Sequence > best.Doc.Sequence):
			best = m
		}
	}
	if best == nil {
		// The mirror was read, and is empty: nothing is published for it to
		// be behind.
		s.Metrics.MirrorBehind.Set(0)
		fmt.Fprintln(s.Log, "port49-inventory: no bundle published yet; the first sync publishes bundle 1, bounded "+
			"by each port49d")
		return nil
	}
	s.publish(best)
	// Until the first sync that works, which a source that can't be read may put off.
	if st, err := s.State.readChanges(); err == nil {
		if s.changes == nil {
			s.keep(&st)
		}
		s.Metrics.DevicesHeld.Set(float64(len(st.Held)))
		s.Metrics.AddressesClaimed.Set(float64(len(st.Claims)))
	}
	fmt.Fprintf(s.Log, "port49-inventory: serving bundle %d (%s), published %s\n", best.Doc.Sequence,
		best.Doc.Bundle, best.Doc.PublishedAt.Format(time.RFC3339))
	if s.otherKey(best) {
		// Not signed again here: it may come from an old backup, and with today's date port49d would take it (spec §13,
		// decision 30).
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d is signed by another key than the signing key %s. The first sync that "+
			"works signs the inventory with the new key. Until then, keep the old key in every verify_key_files, or port49d "+
			"refuses the inventory. If you restored state_dir from a backup, don't add the old key to port49d again: it keeps "+
			"its own inventory until then\n", best.Doc.Sequence, bundle.KeyIDOf(s.Key.Public().(ed25519.PublicKey)))
	}
	s.mirror(ctx) // a mirror behind the state is brought level at once (M7)
	return nil
}

// otherKey is whether p is signed by another key than the signing key: a rotation.
func (s *Syncer) otherKey(p *Published) bool {
	_, _, err := bundle.Open(p.Raw, []ed25519.PublicKey{s.Key.Public().(ed25519.PublicKey)})
	return errors.Is(err, bundle.ErrUnknownKey)
}

func (s *Syncer) publish(p *Published) {
	s.current.Store(p)
	s.Metrics.Published.Set(float64(p.Doc.Sequence))
	s.Metrics.PublishedAt.Set(float64(p.Doc.PublishedAt.Unix()))
	s.Metrics.Devices.Set(float64(len(p.Inv.Devices)))
}

// LastReads, as the one name in Sync's only, is no source's name: the sync judges every source's latest fetch again and reads
// only a source not fetched since start.
const LastReads = ""

// Sync runs one sync for trigger, under Timeout, says what it did, and
// returns it. It fetches the sources named in only — every source when only
// is empty, and any source not fetched since start — and rebuilds the merged
// bundle from every source's latest fetch, so each source syncs on its own
// interval (spec §10). Whatever it found, the mirror is brought level with
// the bundle published (M7). A sync that fails once its caller's ctx is done
// — a shutdown — returns quietly: it is not said, counted or mirrored, and a
// sync that ran past Timeout while its caller waited is still a failure.
func (s *Syncer) Sync(ctx context.Context, trigger string, only ...string) Result {
	res, quiet := s.syncLocked(ctx, trigger, only, nil)
	if !quiet {
		s.mirror(ctx)
	}
	return res
}

// syncLocked is Sync's sync, under the sync lock; quiet is a sync its
// caller's end cut short, which is neither said, counted nor mirrored.
func (s *Syncer) syncLocked(ctx context.Context, trigger string, only []string, allow *allowance) (Result, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(only) > 0 {
		only = slices.DeleteFunc(slices.Clone(only), func(name string) bool { return s.waits(name, trigger) })
		if len(only) == 0 { // Retry reads it once the time is over. The mirror doesn't wait for that
			return Result{}, false
		}
	}
	bounded, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	res := s.sync(bounded, ctx, trigger, only, allow)
	s.tried = s.Now()
	if res.Outcome == OutcomeFailed && ctx.Err() != nil {
		s.unsourced = true // a source may have recovered, and no gauge says so yet: the next Retry judges what was read
		return res, true
	}
	s.Metrics.Syncs.WithLabelValues(trigger, res.Outcome).Inc()
	if res.Outcome != OutcomeFailed { // which judged nothing, so an earlier refusal stands
		s.Metrics.SyncRefused.Set(b2f(res.Outcome == OutcomeRefused))
		s.refusedBy = res.refusedBy
	}
	news := allow != nil // whoever asked for it finds the end in the log
	var lines []string
	for _, f := range res.faults {
		if s.failing[f.source] != f.key {
			s.fails(f.source, f.key)
			news = true
			if f.line != "" && !res.sourced {
				lines = append(lines, f.line)
			}
		}
	}
	s.unsourced = res.Outcome == OutcomeFailed && !res.sourced || res.Outcome == OutcomeRefused && len(res.refusedBy) == 0
	s.Metrics.SyncFailing.Set(b2f(res.Outcome == OutcomeFailed || len(s.failing)+len(s.unread) > 0))
	if (res.Outcome == OutcomePublished || res.Outcome == OutcomeUnchanged) && !res.nothingRead {
		s.Metrics.LastGood.Set(float64(s.Now().Unix()))
	}
	if !res.sourced || news {
		s.say(trigger, res)
	}
	for _, l := range lines {
		fmt.Fprintf(s.Log, "port49-inventory: %s\n", l)
	}
	s.sayUnread(res, s.Now())
	if res.Outcome == OutcomePublished || res.Outcome == OutcomeUnchanged {
		s.keepReads(res.HeldRemovals)
		s.Metrics.DevicesHeld.Set(float64(heldDevices(res)))
		s.Metrics.AddressesClaimed.Set(float64(len(res.Claims)))
		s.sayHeld(res, allow)
	}
	return res, false
}

// sync fetches under ctx, the bounded one; caller is Sync's own, whose end
// (a shutdown) is no source's error. allow is the held changes an operator lets through, nil for none.
func (s *Syncer) sync(ctx, caller context.Context, trigger string, only []string, allow *allowance) Result {
	prev := s.current.Load()
	s.judgeStart(s.Now())
	var unreads []UnreadSource
	var read reads
	held := func(r Result) Result {
		r.Unread, r.faults = unreads, read.faults
		if prev != nil {
			r.Sequence, r.Bundle = prev.Doc.Sequence, prev.Doc.Bundle
		}
		return r
	}
	policyRaw, err := readPolicy(s.PolicyFile)
	s.policyRead.Store(policyHash(policyRaw))
	if err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "policy_file " + s.PolicyFile + ": " + oneLine(err)})
	}
	var inv admission.Inventory
	sources := map[string][]string{}
	owner := map[string]string{}
	var leftOut, bare []string
	var groups []unserved
	problems := map[string]problem{}
	var kept []owned
	hidden := 0
	var unserved []admission.Device
	read = s.readSources(ctx, caller, trigger, only, prev, func(source string) bool { return s.dry || allow.needs(source) },
		allow.goesOnEmpty)
	if read.failed != "" {
		for _, f := range read.faults {
			if f.empty {
				read.failed += allow.movedOutOf(f.source)
			}
		}
		return held(Result{Outcome: OutcomeFailed, Reason: read.failed, sourced: len(read.faults) > 0})
	}
	unreads = append(s.unreadSources(prev, s.Now()), read.old...)
	filled := map[string]bool{} // the devices of those sources
	lists := make([]admission.Inventory, len(s.Sources))
	for i, src := range s.Sources {
		got, ok := s.fetched[src.Name()]
		if !ok {
			got.Devices = publishedFrom(prev, src.Name())
			for _, d := range got.Devices {
				filled[d.Name] = true
			}
		}
		lists[i] = got
	}
	movedOut := s.movedOut(lists)
	bareTwins := twinsWithoutAddress(withoutMovedOut(lists, movedOut))
	for n, src := range s.Sources {
		got := lists[n]
		_, readNow := s.fetched[src.Name()]
		for i, d := range got.Devices {
			// The one rule port49d's Open applies (pre-flight M2).
			if why := bundle.DeviceProblem(d); why != "" {
				label, key := deviceLabel(i, d.Name), d.Name
				switch {
				case label == d.Name:
				case d.SourceID != "":
					label = "ID " + d.SourceID
					key = label
				default:
					key = noKey
				}
				leftOut = append(leftOut, fmt.Sprintf("source %s: device %s %s", src.Name(), label, why))
				groups = group(groups, src, why, label, key)
				problems[d.Name] = problem{src.Name(), why}
				d.Name = label // which can be printed
				unserved = append(unserved, d)
				continue
			}
			if bareTwins[d.Name] {
				label, key := d.Name, noKey
				if d.SourceID != "" {
					label, key = d.Name+" (ID "+d.SourceID+")", "ID "+d.SourceID
				}
				leftOut = append(leftOut, fmt.Sprintf("source %s: device %s %s", src.Name(), label, sameNameNoAddress))
				groups = group(groups, src, sameNameNoAddress, label, key)
				problems[d.Name] = problem{src.Name(), sameNameNoAddress}
				continue
			}
			if len(d.Addresses) == 0 && !movedOut[n][d.Name] {
				bare = append(bare, fmt.Sprintf("source %s: device %s", src.Name(), d.Name))
				groups = group(groups, src, noAddress, d.Name, d.Name)
			}
			place := i
			if !readNow {
				place = -1
			}
			kept = append(kept, owned{src: src.Name(), d: d, place: place})
		}
		for i, w := range got.Withheld {
			hidden++
			d, key := w.Device, w.Device.Name
			label := deviceLabel(i, d.Name)
			if label != d.Name && d.SourceID != "" {
				label, key = "ID "+d.SourceID, "ID "+d.SourceID
			}
			leftOut = append(leftOut, fmt.Sprintf("source %s: device %s %s", src.Name(), label, withheldText(w, "its")))
			groups = groupWithheld(groups, src, w, label, key)
			// One without a platform, which port49 only couldn't check, is left out in any case, with no such check.
			if comparedForDuplicates(w) {
				kept = append(kept, owned{src: src.Name(), d: d, place: -1, out: true})
			}
			d.Name = label
			unserved = append(unserved, d)
		}
	}
	// Counted once every source is read, before any refusal below.
	s.Metrics.LeftOut.Set(float64(len(leftOut)))
	s.Metrics.WithoutAddress.Set(float64(len(bare)))
	s.Metrics.DevicesHidden.Set(float64(hidden))
	for i := range groups {
		groups[i].blind = prev == nil
		groups[i].compare(s.leftOutSaid)
	}
	withLists := func(r Result) Result {
		r.LeftOut, r.WithoutAddress, r.LeftOutSummary, r.groups = leftOut, bare, summaries(groups), groups
		r.Unread, r.nothingRead, r.faults = unreads, read.nothing, read.faults
		return r
	}
	kept = s.withoutMoved(kept)
	// What an emptied source gave before stands in only for the devices that are still under it. One that went over to another source, and is gone from
	// there now, was removed.
	if prev != nil {
		kept = slices.DeleteFunc(kept, func(k owned) bool { return s.emptied[k.src] && !slices.Contains(prev.Doc.Sources[k.src], k.d.Name) })
	}
	// A device that a source read now gives isn't filled in any more, whatever the source it left has answered since the start: its move is judged.
	for _, k := range kept {
		if _, readNow := s.fetched[k.src]; readNow && !s.emptied[k.src] {
			delete(filled, k.d.Name)
		}
	}
	var all []admission.Device
	if dups := findDuplicates(kept); len(dups) > 0 {
		same := s.duplicatesLine(dups)
		return held(Result{Outcome: OutcomeRefused, Reason: same + s.movedFrom(read.faults, dups), same: same,
			Duplicates: duplicateLines(dups), refusedBy: sourcesOf(dups)})
	}
	for _, k := range kept {
		// The signed list has each device's addresses sorted, so that is the order port49d and the broker get, whatever a source
		// writes: the first address is the lowest one.
		k.d.Addresses = slices.SortedFunc(slices.Values(k.d.Addresses), netip.Addr.Compare)
		owner[k.d.Name] = k.src
		all = append(all, k.d)
		if k.out {
			continue
		}
		inv.Devices = append(inv.Devices, k.d)
		sources[k.src] = append(sources[k.src], k.d.Name)
	}
	for _, names := range sources {
		slices.Sort(names)
	}
	if err := admission.Validate(all); err != nil {
		return held(Result{Outcome: OutcomeRefused, Reason: oneLine(err), refusedBy: s.names()})
	}
	// The service judges admission with the policy's own key names (its keys:
	// block), as port49d does (spec §10).
	next, err := bundle.Parse(policyRaw, inv, policy.Env{})
	if err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "policy_file " + s.PolicyFile + ": " + oneLine(err)})
	}
	var prevPol *policy.Policy
	s.loadChanges(s.Now())
	if prev != nil {
		// The bundle published, judged under the policy the service holds
		// now: what the sources changed, not what the policy did.
		if prevPol, err = bundle.Parse(policyRaw, prev.Inv, policy.Env{}); err != nil {
			return held(Result{Outcome: OutcomeFailed, Reason: "the bundle published does not load under policy_file " +
				s.PolicyFile + ": " + oneLine(err)})
		}
	}

	// Judged on what the sources say, before anything is held back: a list that names no device, or that the policy admits none of,
	// is never published, and no approval changes that.
	if err := refuseOutright(next, s.PolicyFile); err != nil {
		return held(s.refusal(err, next))
	}
	fresh := make([]deviceAttrs, len(inv.Devices)) // as the sources gave it, before devices are held
	for i, d := range inv.Devices {
		fresh[i] = deviceAttrs{d.Name, d.Attributes, d.Platform}
	}
	present := map[string]bool{}
	for name := range owner {
		present[name] = true
	}
	// Each device that waits for something waits once, whatever the number of its reasons, so what the entries are is settled before
	// the held changes are.
	judged := s.judge(entries(entryInput{prev: prev, prevPol: prevPol, next: next, source: devicesByName(inv), present: present, owner: owner,
		filled: filled, fresh: fresh, limit: s.MaxRemovedPercent, at: s.Now()}), prev, s.changes.at(s.Now()), allow, s.Now())
	v, err := s.hold(policyRaw, prev, prevPol, next, inv, unserved, filled, allow, judged, s.Now())
	if err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "the inventory with the held devices does not load under policy_file " +
			s.PolicyFile + ": " + oneLine(err)})
	}
	if err := s.holdRemovals(policyRaw, prev, prevPol, &v, judged, present, filled, allow, s.Now()); err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "the inventory with the held devices does not load under policy_file " +
			s.PolicyFile + ": " + oneLine(err)})
	}
	s.sayMoves(prev, owner, v.removals)
	for _, r := range v.removals {
		present[r.Device], owner[r.Device] = true, r.Source // served as before, so not lost
		if r.To != "" {                                     // it stays with the source that had it, whatever the sources give now
			for src := range sources {
				if src != r.Source {
					sources[src] = slices.DeleteFunc(sources[src], func(name string) bool { return name == r.Device })
				}
			}
		}
		if !slices.Contains(sources[r.Source], r.Device) {
			sources[r.Source] = append(sources[r.Source], r.Device)
			slices.Sort(sources[r.Source])
		}
	}
	next, inv = v.next, v.inv
	for _, k := range kept {
		why, out := v.leftOut[k.d.Name]
		if !out {
			continue
		}
		sources[k.src] = slices.DeleteFunc(sources[k.src], func(name string) bool { return name == k.d.Name })
		leftOut = append(leftOut, fmt.Sprintf("source %s: device %s %s", k.src, k.d.Name, why))
		i := slices.IndexFunc(s.Sources, func(src Source) bool { return src.Name() == k.src })
		groups = group(groups, s.Sources[i], oldAddressHeld, k.d.Name, k.d.Name)
	}
	for i := range groups {
		if groups[i].why == oldAddressHeld {
			groups[i].compare(s.leftOutSaid)
		}
	}
	s.Metrics.LeftOut.Set(float64(len(leftOut)))
	withHeld := func(r Result) Result {
		r.Held, r.Allowed, r.Released, r.HeldSummary = v.held, v.allowed, v.released, heldLine(v.held, s.MaxConnectionChanges,
			s.Now().Before(v.state.FullUntil))
		r.KeysReplaced = v.replaced
		for _, c := range v.held {
			if src, ok := owner[c.Device]; ok {
				if r.HeldSources == nil {
					r.HeldSources = map[string]string{}
				}
				r.HeldSources[c.Device] = src
			}
		}
		r.StillHeld, r.AllowWith = v.stillHeld(allow)
		r.StillHeldSummary = stillHeldLine(r.StillHeld, r.AllowWith)
		if len(v.held)+len(v.removals) > 0 {
			r.HeldID, r.Sources = listID(v.held, v.removals), s.names()
			r.Claims, r.ClaimsSummary = v.claims, claimsLine(v.claims, s.claimsSaid, r.HeldID)
		}
		if len(v.removals) > 0 {
			if r.HeldID != s.heldSaid {
				// A device may have moved to another source: every source is read again once, as for a refusal, and not again for the same list.
				r.refusedBy = s.names()
			}
			r.HeldRemovals = v.removals
			r.RemovalHours, r.LossHours = v.hours, v.lossHours
			r.HeldSummary = waitingLine(r)
		}
		r.ApprovedRemovals, r.Back = v.approved, v.back
		if len(v.held)+len(v.removals) > 0 {
			r.RemovalLimit, r.ChangeLimit = s.MaxRemovedPercent, s.MaxConnectionChanges
			r.ChangeCountLost = s.Now().Before(v.state.FullUntil)
			if prev != nil {
				r.SourceDevices = map[string]int{}
				for name, names := range prev.Doc.Sources {
					r.SourceDevices[name] = len(names)
				}
			}
		}
		return withLists(r)
	}
	// Written before anything is published, so that a change is never let through uncounted.
	countChanges := func() error {
		if s.dry {
			return nil
		}
		return s.saveChanges(v.state)
	}
	now := s.Now()
	if err := checkSafety(prev, prevPol, next, present, s.MaxRemovedPercent, s.PolicyFile, now, v.approved); err != nil {
		return held(s.refusal(err, next))
	}
	quarantined := quarantinedIn(next, now)
	generic := genericIn(next)
	// Counted where the bundle in force is next's: unchanged, or published
	// (review M1).
	countGeneric := func() {
		total := 0
		for _, g := range generic {
			total += g.Devices
		}
		s.Metrics.GenericDevices.Set(float64(total))
	}
	// A source that answered with no device, and that no device is under any more, has nothing filled in: they all moved. One whose device
	// waits stays named, since that device is as it was before.
	unreads = slices.DeleteFunc(unreads, func(u UnreadSource) bool {
		done := s.emptied[u.Source] && len(sources[u.Source]) == 0
		if done {
			delete(s.unread, u.Source)
		}
		return done
	})
	// After a restore, port49d refuses a document that names a source filled in, so one that was read since is published anew.
	readSince := prev != nil && slices.ContainsFunc(prev.Doc.UnreadSources, func(name string) bool { return s.unread[name] == nil })
	// After a rotation the same fleet is published once more, under the new key. Without it a fleet that doesn't change keeps
	// the old key in force, and a port49d that starts without that key has no copy it can open.
	rotated := prev != nil && s.otherKey(prev)
	// The signed list names what waits, so a hold that ends or begins with the same devices is published anew; after a restore, port49d
	// refuses a list that names a device it no longer has.
	heldNow := heldRemovalNames(v.removals)
	if prev != nil && !readSince && !rotated && slices.Equal(prev.Doc.HeldRemovals, heldNow) && prev.Doc.Bundle == next.Bundle && maps.EqualFunc(prev.Doc.Sources, sources, slices.Equal[[]string]) {
		if err := countChanges(); err != nil {
			return held(Result{Outcome: OutcomeFailed, Reason: "state_dir " + s.State.Dir + ": " + oneLine(err)})
		}
		countGeneric()
		return held(withHeld(Result{Outcome: OutcomeUnchanged, Quarantined: quarantined, Generic: generic}))
	}
	if s.dry {
		r := Result{Outcome: OutcomePublished, Bundle: next.Bundle, Quarantined: quarantined, Generic: generic,
			Summary: fmt.Sprintf("first bundle: +%d device(s)", len(inv.Devices))}
		if prevPol != nil {
			rep := bundle.Diff(prevPol, next, now)
			r.Sequence, r.Summary, r.Changes = prev.Doc.Sequence, rep.Summary(), rep.Changes
			r.LostDevices, _ = lost(prevPol, next, owner, problems)
			r.NoAccess = rep.NoAccess
		}
		return withHeld(r)
	}
	if err := countChanges(); err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "state_dir " + s.State.Dir + ": " + oneLine(err)})
	}
	seq, err := s.nextSequence(prev)
	if err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "state_dir " + s.State.Dir + ": " + oneLine(err)})
	}
	doc := bundle.NewDocument(seq, s.publishedAt(prev, now), policyRaw, next.PlatformSet(), inv, sources)
	doc.UnreadSources = slices.Sorted(maps.Keys(s.unread))
	doc.HeldRemovals = heldNow
	doc.ApprovedRemovals = approvedList(prev, v.approved, inv, next, doc.PublishedAt)
	raw, err := bundle.Seal(doc, s.Key)
	if err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "sealing bundle " + fmt.Sprint(seq) + ": " + oneLine(err)})
	}
	p := &Published{Raw: raw, Doc: doc, Inv: inv}
	// Kept before served: a bundle the service could not keep is not
	// published, so a restart never serves an older one after a newer.
	if err := s.State.Save(*p); err != nil {
		return held(Result{Outcome: OutcomeFailed, Reason: "state_dir " + s.State.Dir + ": " + oneLine(err)})
	}
	s.publish(p)
	if rotated {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d is the first one signed with the signing key %s. Before you "+
			"remove the old key from verify_key_files, check that every port49d and broker has taken this bundle: the docs have the "+
			"steps on the page Key rotation\n", seq, bundle.KeyIDOf(s.Key.Public().(ed25519.PublicKey)))
	}
	countGeneric()
	if prevPol == nil {
		return withHeld(Result{Outcome: OutcomePublished, Sequence: seq, Bundle: next.Bundle,
			Summary: fmt.Sprintf("first bundle: +%d device(s)", len(inv.Devices)), Quarantined: quarantined, Generic: generic})
	}
	named, n := lost(prevPol, next, owner, problems)
	s.Metrics.ServedLost.Add(float64(n))
	rep := bundle.Diff(prevPol, next, now)
	return withHeld(Result{Outcome: OutcomePublished, Sequence: seq, Bundle: next.Bundle, Summary: rep.Summary(),
		Changes: rep.Changes, Quarantined: quarantined, LostDevices: named, NoAccess: rep.NoAccess, Generic: generic})
}

// refusal is the result for a sync that no limit lets through, err being checkSafety's or refuseOutright's.
func (s *Syncer) refusal(err error, next *policy.Policy) Result {
	if len(next.Devices()) == 0 {
		// Whoever reads this has no device at all: say which sources read by the default tag, and what to do.
		err = fmt.Errorf("%w%s", err, noTaggedText(s.Sources))
	}
	by := s.names()
	// Every source, since the devices one lost may be in another now. None when the source left the config:
	// reading the others doesn't mend that.
	if over := (overBound{}); errors.As(err, &over) && !slices.Contains(by, over.source) {
		by = nil
	}
	return Result{Outcome: OutcomeRefused, Reason: err.Error(), refusedBy: by}
}

// maxWait is the longest that a source's Retry-After keeps port49-inventory from reading it.
const maxWait = time.Hour

// askedFor is each trigger that a person is behind, or that has no read to go on with. They read a source that asks to be left alone.
var askedFor = map[string]bool{"api": true, "signal": true, "startup": true}

// waits is whether source name asks to be left alone, and trigger doesn't override that. Called under mu.
func (s *Syncer) waits(name, trigger string) bool {
	return !askedFor[trigger] && s.Now().Before(s.notBefore[name])
}

// fault is a source that failed in a sync, though it answered since the start. key is what its next failure is compared with, so
// that each is said once, and line says what port49 goes on with.
type fault struct {
	source, key, line string
	// empty is that the source answered with no device.
	empty bool
}

// reads is what readSources found.
type reads struct {
	// nothing is whether sources were asked and none answered.
	nothing bool
	// faults is each source that failed and goes on with its last answer, or that ends the sync.
	faults []fault
	// old is each source whose last answer is used because this sync got none.
	old []UnreadSource
	// failed is why the sync ends here, "" if it goes on.
	failed string
}

// readSources reads each source that is due: named in only, every one when only is empty, and any not tried since the
// start. One that fails goes on with its last answer, or with the devices prev has of it if it may be filled in. The sync ends if a
// source has neither, or if none answered and one of them had since the start. must says of a source that this sync needs its answer: a dry run needs every source's, an approval the sources of what it approves.
// A source that answers in this very sync with no device gives none, and goesOnEmpty says whether the sync goes on with its last answer all the same: an approval only of devices that moved from it. A dry run needs every source's answer, so it does not.
// The ones that failed last time come last, and the ones after a source that used up the time aren't asked. Called under mu.
func (s *Syncer) readSources(ctx, caller context.Context, trigger string, only []string, prev *Published, must, goesOnEmpty func(source string) bool) reads {
	if s.fetched == nil {
		s.fetched, s.read, s.readAt = map[string]admission.Inventory{}, map[string]time.Time{}, map[string]time.Time{}
	}
	if s.unasked == nil {
		s.unasked = map[string]bool{}
	}
	var r reads
	var reasons, unasked []string
	worked, asked, mustEnd, last := 0, 0, false, ""
	for _, src := range s.inOrder() {
		name := src.Name()
		_, cached := s.fetched[name]
		if (cached || s.unread[name] != nil) && len(only) > 0 && !slices.Contains(only, name) {
			continue
		}
		if s.waits(name, trigger) { // with no last answer, or it would be skipped above
			mustEnd = true
			reasons = append(reasons, s.failing[name]+s.whyAllWait(name, prev, must(name)))
			r.faults = append(r.faults, fault{source: name, key: s.failing[name]})
			continue
		}
		if last != "" && ctx.Err() != nil && caller.Err() == nil {
			why := fmt.Sprintf("%s used up sync_timeout (%s)", last, s.timeout())
			s.unasked[name], unasked = true, append(unasked, name)
			switch {
			case must(name) || !cached && s.unread[name] == nil && !s.fills(name, prev):
				mustEnd = true
			case cached:
				r.old = append(r.old, s.oldAnswer(name, "was not read, because "+why,
					"The next sync reads "+name+" first, so run `port49-inventory sync` to have it read now"))
			case s.unread[name] == nil:
				s.unread[name] = &unread{why: "not asked, because " + why}
			}
			reasons = append(reasons, "source "+name+" was not read, because "+why)
			continue
		}
		asked, last = asked+1, name
		delete(s.unasked, name)
		began := s.Now()
		got, err := s.fetch(ctx, caller, src, prev)
		empty := false // it answered with no device, in this very sync
		if err == nil {
			err = suddenlyEmpty(src, got, prev)
			if empty = err != nil; s.emptied == nil {
				s.emptied = map[string]bool{}
			}
			s.emptied[name] = empty
		}
		s.read[name] = s.Now()                // after the fetch, which may take as long as Retry's pause
		if err == nil || !s.waits(name, "") { // another failure doesn't end the time that it asked for
			delete(s.notBefore, name)
		}
		if err == nil {
			worked++
			s.worked(name)
			// Kept only once fetched whole: a failed fetch leaves the last one.
			s.fetched[name], s.readAt[name] = got, began
			continue
		}
		why := oneLine(err)
		reason := "source " + name + ": " + why
		if caller.Err() != nil { // a shutdown, which is no source's failure
			return reads{failed: reason}
		}
		s.Metrics.SourceErrors.WithLabelValues(name).Inc()
		key := localAddr.ReplaceAllString(reason, "")                      // without the time, which is another at each try
		if wait := min(sot.RetryAfter(err), maxWait); wait > 0 && !s.dry { // the service doesn't keep the wait of a dry run
			if s.notBefore == nil {
				s.notBefore = map[string]time.Time{}
			}
			s.notBefore[name] = s.read[name].Add(wait)
			why += ". It asks port49-inventory to wait, so the next read is after " + s.notBefore[name].UTC().Format(time.RFC3339) +
				". If it asks again then, port49-inventory waits again and doesn't log it. `port49-inventory sync` reads it sooner"
			reason = "source " + name + ": " + why
		}
		goesOn := !must(name) || empty && goesOnEmpty(name) // an emptied source may have lost its devices to another: an approval of them goes on
		if !cached && goesOn && s.fills(name, prev) {
			if s.unread[name] == nil {
				s.unread[name] = &unread{}
			}
			s.unread[name].why = why
			s.unread[name].key = key
			s.fails(name, key)
			continue
		}
		f := fault{source: name, key: key, empty: empty}
		if !goesOn {
			return reads{faults: []fault{f}, failed: reason + s.whyAllWait(name, prev, true)}
		}
		if cached {
			o := s.oldAnswer(name, "can't be read ("+why+")", "This goes on until "+name+" answers, and the other sources go on as usual")
			f.line = o.Message
			r.old = append(r.old, o)
		} else {
			mustEnd = true
			reason += s.whyAllWait(name, prev, false)
		}
		r.faults = append(r.faults, f)
		reasons = append(reasons, reason)
	}
	r.nothing = asked > 0 && worked == 0
	if mustEnd || r.nothing && len(r.faults) > 0 {
		r.failed, r.old = strings.Join(reasons, "; "), nil
		if len(unasked) > 0 {
			r.failed += ". Run the sync again: it reads " + strings.Join(unasked, ", ") + " first"
		}
	}
	return r
}

// inOrder is the sources in the order to read them. The ones that a sync didn't ask come first, since the one that used up the time
// may do so again without failing: an answer just over it still counts. The ones whose last read failed come last, since one that
// hangs takes the time of the ones after it. Called under mu.
func (s *Syncer) inOrder() []Source {
	var unasked, works, failed []Source
	for _, src := range s.Sources {
		_, bad := s.failing[src.Name()]
		switch {
		case s.unasked[src.Name()]:
			unasked = append(unasked, src)
		case bad:
			failed = append(failed, src)
		default:
			works = append(works, src)
		}
	}
	return slices.Concat(unasked, works, failed)
}

// oldAnswer is what port49 goes on with for source name, which what says the fault of, and until when. Called under mu.
func (s *Syncer) oldAnswer(name, what, until string) UnreadSource {
	u := UnreadSource{Source: name, Devices: len(s.fetched[name].Devices), LastRead: s.readAt[name].UTC()}
	u.Message = fmt.Sprintf("source %s %s, so port49 goes on with what it last read there at %s, %s ago: %s. A device that was removed in "+
		"%s since then, such as a stolen one, is still in port49. %s", name, what, u.LastRead.Format(time.RFC3339),
		ago(s.Now().Sub(u.LastRead)), countOf(u.Devices), name, until)
	return u
}

// sayMoves logs each device that now comes from another source than the one that had it, and passes, at most ten names. Called under mu.
func (s *Syncer) sayMoves(prev *Published, owner map[string]string, waiting []HeldRemoval) {
	if prev == nil {
		return
	}
	var moved []string
	for source, names := range prev.Doc.Sources {
		for _, name := range names {
			if to, ok := owner[name]; ok && to != source && !slices.ContainsFunc(waiting, func(r HeldRemoval) bool { return r.Device == name && r.To != "" }) {
				moved = append(moved, fmt.Sprintf("%s (from %s to %s)", name, source, to))
			}
		}
	}
	slices.Sort(moved)
	if len(moved) > 0 {
		fmt.Fprintf(s.Log, "port49-inventory: %s now come from another source: %s\n", countOf(len(moved)), upTo(moved, 10))
	}
}

// withoutMoved is kept without the old records of a source that answers with no device, for each name that another source gives now: the
// device moved. What nobody else gives stays as it was. Called under mu.
func (s *Syncer) withoutMoved(kept []owned) []owned {
	gives := map[string]bool{}
	for _, k := range kept {
		if !s.emptied[k.src] {
			gives[k.d.Name] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(kept), func(k owned) bool { return s.emptied[k.src] && gives[k.d.Name] })
}

// movedOut is, for each source, the names that it no longer has and another source gives: it answered with no device. Called under mu.
func (s *Syncer) movedOut(lists []admission.Inventory) []map[string]bool {
	gives := map[string]bool{}
	for i, src := range s.Sources {
		if !s.emptied[src.Name()] {
			for _, d := range lists[i].Devices {
				gives[d.Name] = true
			}
		}
	}
	out := make([]map[string]bool, len(lists))
	for i, src := range s.Sources {
		if s.emptied[src.Name()] {
			out[i] = gives
		}
	}
	return out
}

// withoutMovedOut is the sources' lists without the devices that moved: each is one record, so it isn't its own twin.
func withoutMovedOut(lists []admission.Inventory, movedOut []map[string]bool) []admission.Inventory {
	out := slices.Clone(lists)
	for i, moved := range movedOut {
		if moved != nil {
			out[i].Devices = slices.DeleteFunc(slices.Clone(out[i].Devices), func(d admission.Device) bool { return moved[d.Name] })
		}
	}
	return out
}

// movedFrom is what to do about the names in dups that two sources have when one of them can't be read: the devices may have moved from
// that one. Called under mu.
func (s *Syncer) movedFrom(faults []fault, dups []duplicate) string {
	fails := func(name string) bool {
		_, bad := s.failing[name]
		return bad || s.unread[name] != nil || slices.ContainsFunc(faults, func(f fault) bool { return f.source == name })
	}
	var from, to string
	var moved []string
	for _, dup := range dups {
		if len(dup.records) != 2 || dup.address.IsValid() {
			continue
		}
		a, b := dup.records[0].src, dup.records[1].src
		if fails(b) {
			a, b = b, a
		}
		if !fails(a) || fails(b) || from != "" && (a != from || b != to) {
			continue
		}
		from, to = a, b
		moved = append(moved, dup.name)
	}
	if len(moved) == 0 {
		return ""
	}
	them := "it"
	if len(moved) > 1 {
		them = "them"
	}
	return fmt.Sprintf(". Source %s can't be read, so its devices are the ones from before. If %s moved to %s, take %s out of %s again "+
		"until %s answers. That lets the other changes through", from, firstOf(moved), to, them, to, from)
}

// fails keeps that source name failed, and why. Called under mu.
func (s *Syncer) fails(name, why string) {
	if s.failing == nil {
		s.failing = map[string]string{}
	}
	s.failing[name] = localAddr.ReplaceAllString(why, "")
}

// nextSequence is the sequence the next bundle is published as: above the
// bundle in force, prev, and above every one state_dir keeps. They differ
// only after a Save that wrote published.json and then failed — a full
// disk — which leaves bundle N+1 there but not in force; publishing N+1
// again would be refused as not above it at every sync until a restart
// (final review Minor 2).
func (s *Syncer) nextSequence(prev *Published) (int64, error) {
	floor, err := s.State.floor()
	if err != nil {
		return 0, err
	}
	if prev != nil {
		floor = max(floor, prev.Doc.Sequence)
	}
	return floor + 1, nil
}

// publishedAt is when the next bundle is published: now, or, when this
// host's clock has stepped back to or before the bundle in force's
// published_at, a second after it, said. port49d refuses a document not
// later than the one it holds, so a stable fleet would otherwise leave every
// port49d refusing, and its snapshot ageing, until the fleet next changed
// (final review Minor 3).
func (s *Syncer) publishedAt(prev *Published, now time.Time) time.Time {
	if prev == nil || now.After(prev.Doc.PublishedAt) {
		return now
	}
	at := prev.Doc.PublishedAt.Add(time.Second)
	fmt.Fprintf(s.Log, "port49-inventory: this host's clock (%s) is not after bundle %d's published_at (%s); the "+
		"next bundle is published at %s so every port49d takes it as later: check this host's NTP\n",
		now.UTC().Format(time.RFC3339), prev.Doc.Sequence, prev.Doc.PublishedAt.Format(time.RFC3339),
		at.Format(time.RFC3339))
	return at
}

// mirror brings the mirror's copy level with the bundle published,
// whenever it differs — at Restore and after every sync, whatever the sync
// found — so a failed write is retried and a wiped volume refilled (spec
// §10: the store "holds the most recent bundle"; pre-flight M7). Reading it
// costs one bounded read, under mirrorIO's deadline, and never under the
// sync lock. port49_inventory_mirror_behind is 1 from before the read until
// the copy is shown level, so a mount that hangs shows at once (final review
// I3). A failure is said once per distinct fault and counted; one cut short
// by ctx — a shutdown — is neither.
func (s *Syncer) mirror(ctx context.Context) {
	cur := s.current.Load()
	if s.State.MirrorDir == "" || cur == nil {
		return
	}
	s.Metrics.MirrorBehind.Set(1)
	err := s.mirrorIO(ctx, func() error {
		if have, err := s.State.MirrorRaw(); err == nil && bytes.Equal(have, cur.Raw) {
			return nil
		}
		return s.State.WriteMirror(cur.Raw)
	})
	if ctx.Err() != nil {
		return
	}
	s.mirrorMu.Lock()
	defer s.mirrorMu.Unlock()
	if err == nil {
		s.Metrics.MirrorBehind.Set(0)
		s.mirrorSaid = ""
		return
	}
	s.Metrics.MirrorFailures.Inc()
	if msg := oneLine(err); msg != s.mirrorSaid {
		s.mirrorSaid = msg
		fmt.Fprintf(s.Log, "port49-inventory: mirror_dir %s: %s; the bundle is published from the API and "+
			"state_dir, and a port49d starting with neither the service nor its own copy waits for one\n",
			s.State.MirrorDir, msg)
	}
}

// errMirrorHung is a read or write of mirror_dir that did not return by
// its deadline, or one started while an earlier one is still out.
var errMirrorHung = errors.New("mirror_dir did not answer")

// mirrorIO runs op, a read or write of mirror_dir, in a goroutine and waits
// for it until the deadline (10s) or ctx ends, as port49d reads the mirror
// (pre-flight M4): a FUSE, NFS or object-store CSI mount that hangs blocks
// in the kernel, and O_NONBLOCK does not help on a regular file. One that
// passes its deadline is abandoned, and no other is started while it is
// still out — each later call fails at once — so a hang costs one goroutine,
// not one per sync. A call that finds another's op in flight but not
// abandoned — two passes overlapping on a slow, healthy mount — waits for
// it, within its own deadline and ctx, and then runs its own (fix-wave
// re-review N1).
func (s *Syncer) mirrorIO(ctx context.Context, op func() error) error {
	s.mirrorMu.Lock()
	deadline := s.mirrorDeadline
	s.mirrorMu.Unlock()
	if deadline == 0 {
		deadline = 10 * time.Second
	}
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	hung := func() error {
		return fmt.Errorf("mirror_dir %s did not answer in %s: %w", s.State.MirrorDir, deadline, errMirrorHung)
	}
	s.mirrorMu.Lock()
	for s.mirrorOut != nil {
		out := s.mirrorOut
		select {
		case <-out:
			s.mirrorOut, s.mirrorAbandoned = nil, false
			continue
		default:
		}
		if s.mirrorAbandoned {
			s.mirrorMu.Unlock()
			return fmt.Errorf("mirror_dir %s has not answered a read or write started earlier, which is abandoned: %w",
				s.State.MirrorDir, errMirrorHung)
		}
		s.mirrorMu.Unlock()
		select {
		case <-out:
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return hung()
		}
		s.mirrorMu.Lock()
	}
	done := make(chan struct{})
	s.mirrorOut = done
	s.mirrorMu.Unlock()
	var err error
	go func() { err = op(); close(done) }()
	select {
	case <-done:
		s.mirrorMu.Lock()
		if s.mirrorOut == done {
			s.mirrorOut = nil
		}
		s.mirrorMu.Unlock()
		return err
	case <-ctx.Done():
		// Cut short by a shutdown, not abandoned: a later call waits for it.
		return ctx.Err()
	case <-timer.C:
		s.mirrorMu.Lock()
		if s.mirrorOut == done {
			s.mirrorAbandoned = true
		}
		s.mirrorMu.Unlock()
		return hung()
	}
}

// quarantinedIn is every device next quarantines now, its cause redacted by
// the policy's patterns (spec §5.8): a cause quotes rule text.
func quarantinedIn(next *policy.Policy, now time.Time) []QuarantinedDevice {
	var out []QuarantinedDevice
	for _, q := range next.Quarantines(now) {
		for _, e := range q.Entries {
			if e.Current(now) {
				out = append(out, QuarantinedDevice{Device: q.Device, Platform: q.Platform,
					Cause: platform.RedactQuoted(next.Redactions(), e.Cause)})
				break
			}
		}
	}
	return out
}

// Retry reads again each source that fails or is refused, RetryEvery after it was last read: at its next interval a
// short fault would already have opened a ticket. A source with a shorter interval is left to its schedule, and a fault
// that is no source's is tried again without reading any. It returns at once when nothing is due or a sync runs.
func (s *Syncer) Retry(ctx context.Context) {
	if !s.mu.TryLock() {
		return
	}
	every := s.RetryEvery
	if every == 0 {
		every = 5 * time.Minute
	}
	due := func(name string) bool {
		if until, waits := s.notBefore[name]; waits {
			return !s.Now().Before(until) && s.Now().Sub(s.read[name]) >= every
		}
		interval := s.Intervals[name]
		return (interval == 0 || interval > every) && s.Now().Sub(s.read[name]) >= every
	}
	var together, alone []string
	for _, name := range s.names() {
		switch _, fails := s.failing[name]; {
		case !due(name):
		case slices.Contains(s.refusedBy, name):
			together = append(together, name) // a device may have moved from one to the other
		case fails || s.unasked[name]:
			alone = append(alone, name) // one that hangs would take the next one's time
		}
	}
	if len(together)+len(alone) == 0 && s.unsourced && s.Now().Sub(s.tried) >= every {
		together = []string{LastReads}
	}
	s.mu.Unlock()
	if len(together) > 0 {
		s.Sync(ctx, "retry", together...)
	}
	for _, name := range alone {
		s.mu.Lock()
		still := due(name) // a sync since may have read it
		s.mu.Unlock()
		if still && ctx.Err() == nil {
			s.Sync(ctx, "retry", name)
		}
	}
}

// names is every configured source's name.
func (s *Syncer) names() []string {
	var out []string
	for _, src := range s.Sources {
		out = append(out, src.Name())
	}
	return out
}

// worked forgets that source name failed, and says so. Called under mu.
func (s *Syncer) worked(name string) {
	delete(s.unread, name)
	if _, failed := s.failing[name]; !failed {
		return
	}
	delete(s.failing, name)
	fmt.Fprintf(s.Log, "port49-inventory: source %s can be read again\n", name)
}

// localAddr is this host's end of a connection in a network error, as in "read tcp 10.0.0.5:40001->10.0.0.9:443". Its
// port differs at every try, which makes no failure a new one.
var localAddr = regexp.MustCompile(`(\[[0-9A-Fa-f:.%\w-]+\]|[0-9.]+):\d+->`)

// say writes what a sync did: a publication in full, a refusal or failure
// once per distinct reason, and an unchanged sync only when it ends one.
func (s *Syncer) say(trigger string, res Result) {
	switch res.Outcome {
	case OutcomePublished:
		s.said = ""
		fmt.Fprintf(s.Log, "port49-inventory: sync (%s): published bundle %d (%s): %s; %d quarantined\n", trigger,
			res.Sequence, res.Bundle, res.Summary, len(res.Quarantined))
		for _, c := range res.Changes {
			if c.Security {
				fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, c.Line(""))
			}
		}
		if len(res.NoAccess) > 0 {
			fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, bundle.NoAccessLine(res.NoAccess))
		}
		for _, q := range res.Quarantined {
			fmt.Fprintf(s.Log, "port49-inventory: bundle %d: device %s (%s) is quarantined against the service's "+
				"policy: %s\n", res.Sequence, q.Device, q.Platform, q.Cause)
		}
		for _, l := range res.LostDevices {
			fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, l)
		}
		s.sayLeftOut(res)
		s.sayGeneric(res)
	case OutcomeUnchanged:
		if s.said != "" {
			s.said = ""
			if bad := slices.Sorted(maps.Keys(s.failing)); len(bad) > 0 {
				fmt.Fprintf(s.Log, "port49-inventory: sync (%s): the policy and the other sources are as bundle %d has "+
					"them again, but the last read of %s failed\n", trigger, res.Sequence, strings.Join(bad, ", "))
			} else {
				fmt.Fprintf(s.Log, "port49-inventory: sync (%s): the sources and the policy are as bundle %d has them "+
					"again\n", trigger, res.Sequence)
			}
		}
		// A device left out that leaves the bundle as it was is said too,
		// once: the gauge alone would not name it.
		s.sayLeftOut(res)
		s.sayGeneric(res)
	default:
		key := res.Outcome + "\x00" + cmp.Or(res.same, res.Reason)
		if res.sourced || key != s.said { // a source's failure is compared in syncLocked
			if !res.sourced {
				s.said = key
			}
			still := "no bundle is published yet"
			if res.Sequence > 0 {
				still = fmt.Sprintf("still publishing bundle %d", res.Sequence)
			}
			fmt.Fprintf(s.Log, "port49-inventory: sync (%s) %s; %s: %s\n", trigger, res.Outcome, still, res.Reason)
		}
	}
}

// sayGeneric says each generic platform when the set of them changes.
func (s *Syncer) sayGeneric(res Result) {
	key := fmt.Sprint(res.Generic)
	if key == s.genericSaid {
		return
	}
	s.genericSaid = key
	for _, g := range res.Generic {
		fmt.Fprintf(s.Log, "port49-inventory: bundle %d: %s\n", res.Sequence, g.Line())
	}
}

// ErrNoBundle is Diff's error before the first bundle is published.
var ErrNoBundle = errors.New("no bundle is published yet")

// Diff is what changed from bundle from to the bundle published, both judged
// under the policy the service holds now (spec §12, `inventory diff
// --service`), and that bundle's sequence: one snapshot, so a sync publishing
// meanwhile cannot put a later sequence beside an earlier diff. A bundle no
// longer kept is ErrNotKept.
func (s *Syncer) Diff(from int64) (bundle.Report, int64, error) {
	cur := s.current.Load()
	if cur == nil {
		return bundle.Report{}, 0, ErrNoBundle
	}
	old, err := s.State.At(from, s.keys())
	if err != nil {
		return bundle.Report{}, 0, err
	}
	raw, err := readPolicy(s.PolicyFile)
	if err != nil {
		return bundle.Report{}, 0, err
	}
	o, err := bundle.Parse(raw, old.Inv, policy.Env{})
	if err != nil {
		return bundle.Report{}, 0, err
	}
	n, err := bundle.Parse(raw, cur.Inv, policy.Env{})
	if err != nil {
		return bundle.Report{}, 0, err
	}
	return bundle.Diff(o, n, s.Now()), cur.Doc.Sequence, nil
}

// At is bundle seq: the one published, or one state_dir's history keeps,
// opened against the service's own keys (spec §12, `inventory export
// --from`). ErrNoBundle before the first; ErrNotKept for one not kept.
func (s *Syncer) At(seq int64) (*Published, error) {
	cur := s.current.Load()
	if cur == nil {
		return nil, ErrNoBundle
	}
	if cur.Doc.Sequence == seq {
		return cur, nil
	}
	return s.State.At(seq, s.keys())
}

// DeviceView is one device as GET /v1/devices/{address} shows it: a
// diagnostic, never on a hot path (spec §10).
type DeviceView struct {
	Name       string            `json:"name"`
	Platform   string            `json:"platform"`
	Addresses  []string          `json:"addresses"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Transport  string            `json:"transport"`
	Admission  string            `json:"admission"`
}

// Describe is the device the bundle published gives addr to, with its
// admission under the service's policy.
func (s *Syncer) Describe(addr netip.Addr) (DeviceView, bool) {
	cur := s.current.Load()
	if cur == nil {
		return DeviceView{}, false
	}
	for _, d := range cur.Inv.Devices {
		if !slices.Contains(d.Addresses, addr) {
			continue
		}
		v := DeviceView{Name: d.Name, Platform: d.Platform, Attributes: d.Attributes, Transport: d.Transport,
			Admission: "unknown: policy_file does not load"}
		for _, a := range d.Addresses {
			v.Addresses = append(v.Addresses, a.String())
		}
		if raw, err := readPolicy(s.PolicyFile); err == nil {
			if pol, err := bundle.Parse(raw, cur.Inv, policy.Env{}); err == nil {
				v.Admission = "admitted"
				if r, _ := pol.Admitted(d.Name); r.Refused != "" {
					v.Admission = "refused: " + r.Refused
				}
				if cause, q := pol.Quarantined(d.Name, s.Now()); q {
					v.Admission = "quarantined: " + platform.RedactQuoted(pol.Redactions(), cause)
				}
			}
		}
		return v, true
	}
	return DeviceView{}, false
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// oneLine is err's text on one line.
func oneLine(err error) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(err.Error(), "\n", "; ")), " ")
}

// suddenlyEmpty is the error for a source that answered with no device, and none left out, although the list in force has devices
// of it: that is a source that can't be read, not the removal of every device it gave. A source that never gave one may stay empty.
// To retire a source, take it out of the configuration: its devices are then removals that wait for approval.
func suddenlyEmpty(src Source, got admission.Inventory, prev *Published) error {
	if prev == nil || len(got.Devices) > 0 || len(got.Withheld) > 0 || len(prev.Doc.Sources[src.Name()]) == 0 {
		return nil
	}
	text := fmt.Sprintf("it answered with no device, and port49 has %d devices from it, so nothing of it is removed. If it is gone for "+
		"good, take it out of port49-inventory.yaml", len(prev.Doc.Sources[src.Name()]))
	if n, ok := src.(noTaggedDevices); ok && n.NoTaggedDevices() != "" {
		text += ". " + n.NoTaggedDevices()
	}
	return errors.New(text)
}

// noTaggedDevices is a source that read no device because none has the tag the config left to its default (sot.Source).
type noTaggedDevices interface{ NoTaggedDevices() string }

// noTaggedLines is what each of sources says of reading no device by the default tag.
func noTaggedLines(sources []Source) []string {
	var out []string
	for _, src := range sources {
		if n, ok := src.(noTaggedDevices); ok {
			if l := n.NoTaggedDevices(); l != "" {
				out = append(out, l)
			}
		}
	}
	return out
}

// noTaggedText is the lines as the end of a refusal, or "".
func noTaggedText(sources []Source) string {
	if lines := noTaggedLines(sources); len(lines) > 0 {
		return ". " + strings.Join(lines, ". ")
	}
	return ""
}

// heldDevices is how many devices wait, each once.
func heldDevices(res Result) int {
	names := map[string]bool{}
	for _, c := range res.Held {
		names[c.Device] = true
	}
	for _, r := range res.HeldRemovals {
		names[r.Device] = true
	}
	return len(names)
}

// heldRemovalNames is the devices that wait for approval, each once, sorted; nil when none do.
func heldRemovalNames(removals []HeldRemoval) []string {
	var names []string
	for _, r := range removals {
		names = append(names, r.Device)
	}
	slices.Sort(names)
	return slices.Compact(names)
}
