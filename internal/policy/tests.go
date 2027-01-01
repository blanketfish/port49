package policy

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/platform"
)

// CommandRaw is the authorization request a device sends for a typed command
// line: `service=shell`, the first word as `cmd`, the rest as `cmd-arg`, the
// words kept exactly as typed.
func CommandRaw(line string) []string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return []string{"service=shell"}
	}
	raw := []string{"service=shell", "cmd=" + f[0]}
	for _, a := range f[1:] {
		raw = append(raw, "cmd-arg="+a)
	}
	return raw
}

// commandRaw is CommandRaw as a device on platformName sends it: where the
// platform splits interface names (IOS-XE, tests/lab/results/
// L21-cisco_iosxe.md), an argument written as a name and an index joined
// arrives as the two, so it is sent as the two here, and split lists each
// such word. The daemon decides what the device sends, and explain and the
// policy tests must answer as it does.
func (p *Policy) commandRaw(line, platformName string) (raw, split []string) {
	raw = CommandRaw(line)
	if !p.dialect(platformName).SplitsInterfaceNames || len(raw) < 2 {
		return raw, nil
	}
	out := slices.Clone(raw[:2])
	for _, a := range raw[2:] {
		if head, index, ok := engine.SplitName(strings.TrimPrefix(a, "cmd-arg=")); ok {
			out = append(out, "cmd-arg="+head, "cmd-arg="+index)
			split = append(split, fmt.Sprintf("`%s` as `%s %s`", head+index, head, index))
			continue
		}
		out = append(out, a)
	}
	return out, split
}

// splitNotes is the caveat for a line commandRaw split on platformName. It
// is left out where a word split is a value redaction hides, in the line or
// in the policy's rules: the note would print it split, which no writer
// recognizes (spec §5.8).
func (p *Policy) splitNotes(line, platformName string) []string {
	_, split := p.commandRaw(line, platformName)
	if len(split) == 0 {
		return nil
	}
	words := strings.Fields(line)
	ruleSecrets := append(platform.HiddenValues(p.ruleRedactions(), words), p.ruleHiddenValues()...)
	logSecrets := append(platform.HiddenValues(p.Redactions(), words), p.HiddenValues()...)
	withheld := false
	for _, w := range words {
		if _, _, ok := engine.SplitName(w); ok {
			if hidden(ruleSecrets, w) {
				return nil
			}
			withheld = withheld || hidden(logSecrets, w)
		}
	}
	if withheld {
		// Only the log's list hides the word: the note stays, without the words.
		return []string{fmt.Sprintf("%s splits an interface name from its index, so this was evaluated as IOS-XE sends "+
			"an interface name (tests/lab/results/L21-cisco_iosxe.md); a word here that is not an interface name "+
			"reaches the device whole, and may be decided otherwise", platformName)}
	}
	return []string{fmt.Sprintf("%s splits an interface name from its index, so this was evaluated as IOS-XE sends "+
		"an interface name (tests/lab/results/L21-cisco_iosxe.md): %s; a word here that is not an interface name "+
		"reaches the device whole, and may be decided otherwise", platformName, strings.Join(split, ", "))}
}

// Decide resolves a subject (or, with principal set, a principal) on a device
// and decides one command line with the very blob a mint would write: encoded,
// decoded and compiled, the path the daemon takes, on the words the device
// sends for the line (commandRaw). It is what `port49 explain` and `port49
// policy test` both run.
func (p *Policy) Decide(subject, principal string, d admission.Device, line string, now time.Time) (Resolution, engine.Outcome, error) {
	res, err := p.resolveFor(subject, principal, d, now)
	if err != nil {
		return res, engine.Outcome{}, err
	}
	return p.decideResolved(res, d, line)
}

// decideResolved decides line against a resolution's blob, with the evaluator
// the daemon runs.
func (p *Policy) decideResolved(res Resolution, d admission.Device, line string) (Resolution, engine.Outcome, error) {
	body, hash, err := engine.Encode(res.Blob)
	if err != nil {
		return res, engine.Outcome{}, err
	}
	b, err := engine.Decode(hash, body)
	if err != nil {
		return res, engine.Outcome{}, err
	}
	prog, err := engine.Compile(b)
	if err != nil {
		return res, engine.Outcome{}, err
	}
	raw, _ := p.commandRaw(line, d.Platform)
	return res, prog.Command(raw), nil
}

// sessionOnlyLimit is spec §13 decision 21's limit as explain and the policy
// tests state it on a platform that does not authorize commands: the
// post-login controls that do not reach a live session, and, on a projected
// platform (Junos), the one request that does come and what bounds the rest.
// The Junos sentence keys on the platform, not on projection: L36 measured the
// re-authorization on a juniper_junos that projects nothing, and on one that projects. L36 measured only juniper_junos, so any other platform,
// juniper_evo included, is told only that none is known.
func sessionOnlyLimit(platformName string, dialect platform.Dialect) string {
	const controls = "the end of the longest session, a revocation, a username change and the warning before a session ends each act " +
		"at the next authorization request"
	if platformName != "juniper_junos" {
		return controls + ", and the device is not known to make one after login, so do not rely on any of them " +
			"to reach a live session there"
	}
	out := controls + ", which the device makes after login only where authorization-time-interval is set: one " +
		"re-authorization an interval after login was measured, and port49 denied a revoked principal there without " +
		"the device ending the session (the session's next command printed an error, '^', instead of output; " +
		"tests/lab/results/L36-juniper_*.md). It asks only that once: no second request came within 20 minutes, " +
		"so a control made after the first re-authorization did not reach the session; close it on the device " +
		"(tests/lab/results/L40-juniper_*.md). " +
		"Otherwise none of them reaches a live session there"
	if dialect.Projected() {
		out += ", and what ends an idle one is the class idle-timeout port49 platform export --classes renders " +
			"from max_session_age"
	}
	return out
}

// Caveats are what port49's answer does not promise on this platform (spec
// §4, "Platform caveat"; §5.6, "Where these controls do not reach"; §12):
// explain and the policy tests must say so rather than report a decision the
// device will not honor.
func Caveats(platformName string, dialect platform.Dialect, o engine.Outcome) []string {
	var out []string
	if dialect.Projected() {
		out = append(out, fmt.Sprintf("%s does not send per-command authorization (supports: %s): the device "+
			"decides this command itself, from the session reply's projection of these rules (command_projection: %s); %s",
			platformName, strings.Join(dialect.Supports, ", "), dialect.CommandProjection,
			sessionOnlyLimit(platformName, dialect)))
	} else if !dialect.Authorizes("commands") {
		out = append(out, fmt.Sprintf("%s does not send per-command authorization (supports: %s): the device "+
			"never asks port49 about this command; %s", platformName, strings.Join(dialect.Supports, ", "),
			sessionOnlyLimit(platformName, dialect)))
	}
	if len(o.Pipeline) > 0 && !dialect.PipeAuthorized {
		note := fmt.Sprintf("%s never sends port49 a command with its | (pipe_authorized: false). The rules cover the command "+
			"before the |, and the role's pipe list has no effect. The role's privilege and the device decide what may follow", platformName)
		if platformName == "arista_eos" {
			note += ". EOS asks about a filter that runs a program or writes a file, such as grep or redirect, on its own, and " +
				"port49 refuses it for every role; use | include"
		}
		out = append(out, note)
	}
	return out
}

// ProjectionCaveats say what the device does with a command under a
// projected session reply (spec §8, "Verification"): whether it runs it, and
// that its effective set is its class ∩ the wire, the class half outside
// port49. Where port49 permits what the device refuses, the projection is
// narrower there, which fails closed and is said. A rule it quotes has each
// value secrets holds redacted first (platform.QuoteShown).
func ProjectionCaveats(res Resolution, platformName string, o engine.Outcome, secrets []string) []string {
	pr := res.Projection
	if pr == nil {
		return nil
	}
	var out []string
	// Said whatever the line: a line with no command is still answered
	// under that reply.
	if pr.FailClosed != "" {
		out = append(out, fmt.Sprintf("the composition cannot be told to %s faithfully (%s): %s; this subject "+
			"gets the fail-closed reply there, every command denied but what the projection proved, "+
			"and policy test fails on it", platformName, pr.FailClosed, pr.Refusal.Why))
	}
	if len(o.Vector) == 0 {
		return out
	}
	runs := pr.Device(o.Vector)
	verb := "refuses"
	if runs {
		verb = "runs"
	}
	out = append([]string{fmt.Sprintf("under the session reply's projection (%s shape) the device %s it; what it "+
		"runs is its class ∩ the wire, and the class half is the device's configuration, outside port49", pr.Shape, verb)}, out...)
	if o.Permit && !runs {
		out = append(out, fmt.Sprintf("port49 permits this and the projection does not carry it to %s: the "+
			"device refuses it, which fails closed", platformName))
	}
	// An allow past the bits that no cell measured is read as running, the
	// wider reading; the carve-outs measured are predicted as they were
	// measured (Result.Unmeasured, Facts.AllowPastCarve).
	if runs && pr.Unmeasured(o.Vector) {
		out = append(out, "the device may refuse it: the allow that carries it is sent under bits that "+
			"do not reach it, and what a Junos allow does there is unmeasured")
	}
	return out
}

// TestResult is one `tests:` entry's run.
type TestResult struct {
	Test    Test
	Permit  bool
	Reason  decision.Reason
	Outcome engine.Outcome
	// MintError is the mint item error the broker would answer instead of
	// minting (MintCheck), or device_unconfigured: the test is a deny and
	// carries no reason, since no decision is made.
	MintError string
	// Level and Ceiling are what the subject resolved to on the device, for
	// a test that asserts them; Ceiling is NoCeiling where the grants set
	// none.
	Level, Ceiling string
	// PrivLvl is the device privilege the session lands at, a number or
	// NoCeiling's `none`, and Enable the subject's mechanism, for a minted
	// session.
	PrivLvl, Enable string
	// Reply is the session reply, placeholders empty (sessionReply).
	Reply []string
	// API is the subject's broker API rights, sorted.
	API []string
	// PerLoginMFA is the requirement the subject resolved to on the device,
	// for a minted session.
	PerLoginMFA MFARequirement
	Pass        bool
	Err         error
	Caveats     []string
}

// onlyAPI reports whether a session test asserts API rights and nothing else.
func (t Test) onlyAPI() bool {
	return t.AssertsAPI && t.Privilege == "" && t.MaxPrivilege == "" && t.PrivLvl == "" && t.Enable == "" && !t.AssertsReply &&
		t.MFA == nil
}

// subjectFor names the subject a test's subject or principal resolves to,
// or none.
func (p *Policy) subjectFor(subject, principal string) string {
	if subject != "" {
		return subject
	}
	return p.byID[principal]
}

// Session reports whether the test asserts the session alone.
func (t Test) Session() bool { return strings.TrimSpace(t.Command) == "" }

// RunTests runs the file's tests against its inventory at now (spec §11,
// §12), answering in the mint's order as explain does: a principal with no
// grant on the device is a deny, no_grants_matched; a device with no platform
// is refused device_unconfigured; any principal on a quarantined device is a
// deny, device_quarantined; and a mint the broker would refuse (MintCheck)
// permits nothing. A session test (Session) passes where the mint would be
// made, with the level and ceiling it asserts.
func (p *Policy) RunTests(now time.Time) []TestResult {
	var out []TestResult
	for _, t := range p.tests {
		r := TestResult{Test: t}
		d, ok := p.device(t.Device)
		if !ok {
			// The inventory no longer names it: CI fails the test, and the
			// load that built this policy did not (plan 6a, I3).
			r.Err = fmt.Errorf("device %q is not in the inventory", t.Device)
			out = append(out, r)
			continue
		}
		var res Resolution
		var o engine.Outcome
		var err error
		if t.Session() {
			res, err = p.resolveFor(t.Subject, t.Principal, d, now)
		} else {
			res, o, err = p.Decide(t.Subject, t.Principal, d, t.Command, now)
		}
		switch {
		case errors.Is(err, ErrNoGrants):
			r.Reason = decision.NoGrantsMatched
		case d.Platform == "":
			r.MintError = "device_unconfigured"
		case errors.Is(err, ErrDeviceQuarantined):
			r.Reason = decision.DeviceQuarantined
		case errors.Is(err, ErrDeviceRefused):
			r.Reason = decision.DeviceUnknown
		case err != nil:
			r.Err = err
		default:
			if r.MintError, _ = mintCheck(res, p.principalsOf(t.Subject, t.Principal), d.Name); r.MintError != "" {
				break
			}
			r.Level, r.Ceiling, r.Enable, r.PrivLvl = res.Level, res.Ceiling, res.Enable, NoCeiling
			r.Reply, r.PerLoginMFA = sessionReply(res), res.PerLoginMFA
			if r.Ceiling == "" {
				r.Ceiling = NoCeiling
			}
			if n, ok := p.devicePrivLvl(res, d.Platform); ok {
				r.PrivLvl = strconv.Itoa(int(n))
			}
			if t.Session() {
				break
			}
			r.Permit, r.Reason, r.Outcome = o.Permit, o.Reason, o
			r.Caveats = append(Caveats(d.Platform, p.dialect(d.Platform), o), p.splitNotes(t.Command, d.Platform)...)
			r.Caveats = append(r.Caveats, ProjectionCaveats(res, d.Platform, o, p.HiddenValues())...)
		}
		// API rights belong to the subject, not to a session on a device, so
		// they are read whether or not the mint would be made (spec §12).
		if name := p.subjectFor(t.Subject, t.Principal); name != "" {
			r.API = slices.Clone(p.subs[name].API)
			slices.Sort(r.API)
		}
		// A level or ceiling is asserted of a session the mint would make,
		// so it fails wherever no level was resolved.
		minted := r.Err == nil && r.Ceiling != ""
		if minted {
			if res.PerLoginMFA.Workload && res.PerLoginMFA.Required() {
				r.Caveats = append(r.Caveats, "per_login_mfa "+workloadMeets)
			}
			for _, a := range res.LeftOff {
				r.Caveats = append(r.Caveats, fmt.Sprintf("%s (%s) is not sent to %s: under `all`, idletime and "+
					"timeout are left off a projected platform, whose idle limit is the device's login class's", a.Attribute, a.Source, d.Platform))
			}
		}
		r.Pass = r.Err == nil && (t.Privilege == "" || minted && t.Privilege == r.Level) &&
			(t.MaxPrivilege == "" || minted && t.MaxPrivilege == r.Ceiling) &&
			(t.PrivLvl == "" || minted && samePrivLvl(t.PrivLvl, r.PrivLvl)) &&
			(t.Enable == "" || minted && t.Enable == r.Enable) &&
			(!t.AssertsReply || minted && slices.Equal(t.Reply, r.Reply))
		r.Pass = r.Pass && (!t.AssertsAPI || slices.Equal(t.API, r.API)) &&
			(t.MFA == nil || minted && t.MFA.Matches(r.PerLoginMFA))
		if t.Session() {
			// A test asserting API rights alone needs no mint.
			r.Pass = r.Pass && (minted || t.onlyAPI())
		} else {
			verdict := "deny"
			if r.Permit {
				verdict = "permit"
			}
			r.Pass = r.Pass && verdict == t.Expect && (t.Reason == "" || decision.Reason(t.Reason) == r.Reason)
		}
		out = append(out, r)
	}
	return out
}

// samePrivLvl compares an asserted priv_lvl with the resolved one, reading
// the number as a number, so `015` is 15.
func samePrivLvl(asserted, resolved string) bool {
	if asserted == resolved {
		return true
	}
	a, errA := strconv.Atoi(asserted)
	b, errB := strconv.Atoi(resolved)
	return errA == nil && errB == nil && a == b
}

// devicePrivLvl is the device privilege a resolved session lands at on a
// platform (spec §12): the priv-lvl its session reply sends after §6
// layering, read as the daemon reads it with the placeholders a mint cannot
// know left empty, or where the reply sends none, the number the platform
// gives the level. ok is false where neither says.
func (p *Policy) devicePrivLvl(res Resolution, platformName string) (uint8, bool) {
	if n, _, ok := engine.GrantedPrivLvl(sessionReply(res)); ok {
		return n, true
	}
	if res.Level == "" {
		return 0, false
	}
	return p.privLvl(p.dialect(platformName), res.Level)
}

// sessionReply is the session reply a resolution sends, after §6 layering,
// with the placeholders a mint cannot know left empty (spec §12): what the
// gate compares and a session test's reply: asserts. No privilege-bearing
// attribute carries a placeholder (checkAttributes), so what it leaves empty
// carries none.
func sessionReply(res Resolution) []string {
	attrs, err := res.Blob.SessionAttributes(engine.Values{})
	if err != nil {
		attrs = res.Blob.Attributes
	}
	return append([]string{}, attrs...)
}

// resolveFor resolves a subject, or with principal set a principal, on a
// device, as Decide does before it decides anything.
func (p *Policy) resolveFor(subject, principal string, d admission.Device, now time.Time) (Resolution, error) {
	if principal != "" {
		return p.Resolve(principal, d, now)
	}
	return p.ResolveSubject(subject, d, now)
}

// Dialect is the platform's dialect under this policy's environment.
func (p *Policy) Dialect(platformName string) platform.Dialect { return p.dialect(platformName) }

// Device looks a device up in the inventory the policy was loaded against.
func (p *Policy) Device(name string) (admission.Device, bool) { return p.device(name) }
