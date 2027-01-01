// Package synccmd is what `port49 inventory sync` and `port49-inventory sync` share: one runs where a person is and has a
// certificate, the other on the service's host and uses its local socket. The flags, the output and the exit codes are the same.
package synccmd

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/bundle"
	"github.com/blanketfish/port49/internal/inventory"
	"github.com/blanketfish/port49/internal/termstyle"
)

// Wait is how long a sync command waits for the service's
// answer: longer than the sync_timeout default, 5m, which bounds the sync
// itself (conflict scan F16). A variable for the test.
var Wait = inventory.CommandWait

// Local is the command on the service's own host. The service's messages name it.
const Local = "port49-inventory sync"

// Flags is the flags of both commands.
type Flags struct {
	showLeftOut, dryRun, asJSON bool
	allow                       string
	devices                     stringsFlag
	// Context ends the command early, as Ctrl-C does; nil is never.
	Context context.Context
	// asked is how far the run got, for Ctrl-C to say only what is known: 0 nothing was sent, 1 the request is on its way, 2 it began.
	asked int
	// Touch is set where an approval asks for a touch: a refusal then says that no touch was asked for.
	Touch bool
}

// notOnList is a device named with --device that the list does not have.
type notOnList struct{ device string }

func (e *notOnList) Error() string { return e.device + " is not on the list" }
func (e *notOnList) Unwrap() error { return inventory.ErrNotOnList }

// stringsFlag is a flag given once per value.
type stringsFlag []string

func (f *stringsFlag) String() string     { return strings.Join(*f, ",") }
func (f *stringsFlag) Set(v string) error { *f = append(*f, v); return nil }

func Register(fs *flag.FlagSet) *Flags {
	f := &Flags{}
	fs.BoolVar(&f.showLeftOut, "show-left-out", false, "Also list every device that port49 can't serve: the ones it left out, "+
		"with the reason, and the ones with no address. If the sync is refused because a name or an address is there more than once, "+
		"list each device that has it. Nothing is listed for another refusal.")
	fs.BoolVar(&f.dryRun, "dry-run", false, "Publish nothing. Show what a sync would change, and which new TACACS+ keys, "+
		"transports and addresses it would hold back. It reads port49-inventory.yaml again: if you edited it, or a secret it names, since the service "+
		"started, it shows what the edited file would do after a restart, and says so.")
	fs.StringVar(&f.allow, "approve", "", "The ID of the list of waiting changes and removals that you looked at: sync, and let "+
		"the ones on that list through. A device that sends from an address it loses, or has another key or transport, can't log in until you change it.")
	fs.Var(&f.devices, "device", "With --approve: approve only this device. Give the flag again for each further device. "+
		"A stolen device goes out at once this way.")
	fs.BoolVar(&f.asJSON, "json", false, "Print the service's whole answer as JSON. `approve_id` in it is the ID for --approve, and `held_removals` and `held` are what waits.")
	return f
}

// Wrong is what is wrong with the flags, once parsed, or nothing.
func (f *Flags) Wrong(fs *flag.FlagSet) string {
	given := false
	fs.Visit(func(x *flag.Flag) { given = given || x.Name == "approve" })
	switch {
	case f.dryRun && f.allow != "":
		return "give --dry-run or --approve, not both"
	case given && !changeID.MatchString(f.allow):
		return "--approve needs the ID that `" + fs.Name() + " --dry-run` prints, 16 digits and letters a to f"
	case len(f.devices) > 0 && f.allow == "":
		return "--device goes with --approve"
	}
	return ""
}

// Service is what a sync command asks: the service itself over its local socket, or a broker in front of it.
type Service interface {
	Start(ctx context.Context, req inventory.RunRequest) (inventory.RunState, error)
	State(ctx context.Context, run string) (inventory.RunState, error)
	Waiting(ctx context.Context, id string) (inventory.Waiting, error)
}

// PollEvery is how often a started run is asked about, and StillWaiting how long before the command says that it still waits.
// Variables for the tests.
var (
	PollEvery    = time.Second
	StillWaiting = 15 * time.Second
)

// Run asks svc for the sync and prints what it did. name is the command, and after where to look if no answer comes. An approval
// prints the list it approves first, and does not go on if the list is not the one the ID names.
func (f *Flags) Run(svc Service, name, after string, stdout, stderr io.Writer) int {
	svc = &progress{Service: svc, asked: &f.asked}
	return f.RunWith(func(ctx context.Context) (inventory.Result, error) {
		req := inventory.RunRequest{DryRun: f.dryRun}
		if f.allow != "" {
			wt, err := svc.Waiting(ctx, f.allow)
			if err != nil {
				return inventory.Result{}, err
			}
			if len(wt.Devices()) == 0 {
				return inventory.Result{}, errNothingWaits
			}
			a := &inventory.Approval{ID: f.allow, Devices: slices.Compact(slices.Sorted(slices.Values(f.devices)))}
			if len(a.Devices) == 0 {
				a.Count = len(wt.Devices())
			} else {
				a.Count = len(a.Devices)
				if d, ok := offList(wt, a.Devices); ok {
					return inventory.Result{}, &notOnList{d}
				}
			}
			if f.asJSON {
				PrintApproving(stderr, wt, a.Devices) // standard output is the result alone
			} else {
				PrintApproving(stdout, wt, a.Devices)
			}
			req.Approve = a
		}
		return Ask(ctx, svc, req, name, stderr)
	}, name, after, stdout, stderr)
}

// progress is a Service that notes how far the command got.
type progress struct {
	Service
	asked *int
}

func (p *progress) Start(ctx context.Context, req inventory.RunRequest) (inventory.RunState, error) {
	*p.asked = 1
	st, err := p.Service.Start(ctx, req)
	if err == nil {
		*p.asked = 2
	}
	return st, err
}

// errNothingWaits is a list that is kept and has nothing left on it: not a failure.
var errNothingWaits = errors.New("nothing on this list waits any more")

// offList is the first device that is not on the list.
func offList(wt inventory.Waiting, devices []string) (string, bool) {
	all := wt.Devices()
	i := slices.IndexFunc(devices, func(d string) bool { return !slices.Contains(all, d) })
	if i < 0 {
		return "", false
	}
	return devices[i], true
}

// Ask starts a run and asks about it until it is done, once a second. After StillWaiting it says, once, that it still waits.
func Ask(ctx context.Context, svc Service, req inventory.RunRequest, name string, stderr io.Writer) (inventory.Result, error) {
	st, err := svc.Start(ctx, req)
	if err != nil {
		return inventory.Result{}, err
	}
	began, said := time.Now(), false
	for {
		if st.State == inventory.RunDone {
			switch {
			case st.Result != nil:
				return *st.Result, nil
			case st.Error != "":
				return inventory.Result{}, inventory.ErrorOf(st.Error)
			}
			return inventory.Result{}, errors.New("the run ended with no result")
		}
		if !said && time.Since(began) >= StillWaiting {
			said = true
			if st.State == inventory.RunWaiting {
				fmt.Fprintf(stderr, "%s: still waiting: another sync is running\n", name)
			} else {
				fmt.Fprintf(stderr, "%s: still running: a source is slow to answer\n", name)
			}
		}
		select {
		case <-ctx.Done():
			return inventory.Result{}, ctx.Err()
		case <-time.After(PollEvery):
		}
		if st, err = svc.State(ctx, st.Run); err != nil {
			return inventory.Result{}, err
		}
	}
}

// PrintApproving prints what a person is about to approve: the lines of the list for the devices named, or for all of it.
func PrintApproving(w io.Writer, wt inventory.Waiting, devices []string) {
	// The rows are worded as a dry run words them, from the same fields of the same kind of answer.
	res := inventory.Result{Sources: wt.Sources, RemovalLimit: wt.RemovalLimit}
	want := func(d string) bool { return len(devices) == 0 || slices.Contains(devices, d) }
	type row struct{ kind, device, rest string }
	var rows []row
	kindWidth, width := 0, 0
	for _, r := range wt.HeldRemovals {
		if want(r.Device) {
			rows = append(rows, row{removalKind(r), r.Device, strings.TrimSpace(r.Platform+"  "+r.Addresses) + "  " + whyRemoval(r, res.RemovalLimit, res.LeftFile(r))})
			kindWidth, width = max(kindWidth, len(removalKind(r))), max(width, len(r.Device))
		}
	}
	for _, c := range wt.Held {
		if want(c.Device) {
			rows = append(rows, row{"change", c.Device, c.Text()})
			kindWidth, width = max(kindWidth, len("change")), max(width, len(c.Device))
		}
	}
	names := map[string]bool{}
	for _, r := range rows {
		names[r.device] = true
	}
	fmt.Fprintf(w, "Approve list %s: %s\n", inventory.Printable(wt.ID), devicesOf(len(names)))
	for i, r := range rows {
		if i == waitingLines {
			fmt.Fprintf(w, "  ... and %d more\n", len(rows)-i)
			break
		}
		fmt.Fprintf(w, "  %-*s  %-*s  %s\n", kindWidth, r.kind, width, inventory.Printable(r.device), inventory.Printable(r.rest))
	}
}

// RunWith is Run with ask in place of the service's answer, for a test.
func (f *Flags) RunWith(ask func(context.Context) (inventory.Result, error), name, after string, stdout, stderr io.Writer) int {
	parent := f.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, Wait)
	defer cancel()
	res, err := ask(ctx)
	if err != nil {
		if errors.Is(err, errNothingWaits) {
			fmt.Fprintf(stdout, "%s\n", err)
			return 0
		}
		if parent.Err() != nil {
			switch {
			case f.asked == 0:
				fmt.Fprintf(stderr, "%s: stopped. No sync was asked for, and nothing was approved\n", name)
			case f.asked == 1 && f.allow != "":
				fmt.Fprintf(stderr, "%s: stopped while the request was being sent, so it may have started. See what waits: %s --dry-run\n", name, name)
			case f.asked == 1:
				fmt.Fprintf(stderr, "%s: stopped while the request was being sent, so a sync may have started. Run the command again to see the result\n", name)
			default:
				fmt.Fprintf(stderr, "%s: stopped. The sync goes on at port49-inventory. Run the command again to see the result\n", name)
			}
			return 130
		}
		// A connection never made asked for nothing. Only an ask sent and
		// not answered in time may still be running at the service.
		var ne net.Error
		switch {
		case errors.Is(err, inventory.ErrNoConnection):
			fmt.Fprintf(stderr, "%s: %v; no sync was asked for\n", name, err)
		case errors.Is(err, inventory.ErrUnknownChange):
			fmt.Fprintf(stderr, "%s: there is no list %s any more, so nothing was approved. A list is kept for a day after it changed. "+
				"See what waits now: %s --dry-run. An ID from port49d is for inventory.approve_changes in port49d.yaml, not for this "+
				"command\n", name, f.allow, name)
		case errors.Is(err, inventory.ErrNotOnList) && f.Touch:
			var n *notOnList
			errors.As(err, &n)
			fmt.Fprintf(stderr, "%s: %s is not on list %s. No touch was asked for\n", name, inventory.Printable(n.device), f.allow)
		case errors.Is(err, inventory.ErrNotOnList):
			fmt.Fprintf(stderr, "%s: a device you named is not on list %s, so nothing was approved. `%s --dry-run` shows the devices\n",
				name, f.allow, name)
		case errors.Is(err, inventory.ErrWrongCount):
			fmt.Fprintf(stderr, "%s: list %s has changed since it was shown, so nothing was approved. Look at it again: %s --dry-run\n",
				name, f.allow, name)
		case errors.Is(err, inventory.ErrBusy):
			fmt.Fprintf(stderr, "%s: port49-inventory is busy with other syncs. Try again in a minute\n", name)
		case errors.Is(err, inventory.ErrTooManyToApprove):
			fmt.Fprintf(stderr, "%s: list %s has more than %d devices, and one approval may name that many at most, so nothing was approved. "+
				"Name some of them with --device, and approve the rest in another call\n", name, f.allow, bundle.MaxRemovals)
		case ctx.Err() == context.DeadlineExceeded || (errors.As(err, &ne) && ne.Timeout()):
			fmt.Fprintf(stderr, "%s: no answer within %v; the service may still finish the sync: %s\n", name, Wait, after)
		default:
			fmt.Fprintln(stderr, name+":", err)
		}
		return 1
	}
	if f.asJSON {
		if err := json.NewEncoder(stdout).Encode(res); err != nil {
			fmt.Fprintln(stderr, name+":", err)
			return 1
		}
		return Code(res)
	}
	var said bytes.Buffer
	code := PrintResultAs(&said, res, f.showLeftOut, name, termstyle.New(stdout, os.Getenv))
	stdout.Write(said.Bytes())
	return code
}

// changeID is the shape of an ID of held changes.
var changeID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// Code is a sync's exit code: 0 for published and unchanged, 3 for the same without an answer from every source, 1 otherwise.
// It is 1 too for a dry run that would hold a change back, and if a change that was to be let through is held all the same.
func Code(res inventory.Result) int {
	if res.Outcome != "published" && res.Outcome != "unchanged" || res.DryRun && len(res.Held)+len(res.HeldRemovals) > 0 || len(res.StillHeld) > 0 || res.Approval == inventory.ApprovalChanged {
		return 1
	}
	if len(res.Unread) > 0 {
		return 3
	}
	return 0
}

// printUnread prints a line for each source whose devices are the ones published before, since it can't be read.
func printUnread(w io.Writer, res inventory.Result) {
	for _, u := range res.Unread {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(u.Message))
	}
}

// waitingLines is how many devices a plain sync lists of those that wait; a dry run lists every one.
const waitingLines = 10

// shownWhy is the text of r's reason number k as a row shows it, without the hour's numbers. At the sync that sets it waiting they are in
// the limit line, at a later sync the ones it began to wait with stand once below the list (limitLines).
func shownWhy(r inventory.HeldRemoval, k int) string {
	if k >= len(r.Why) {
		return ""
	}
	w := r.Why[k]
	if _, text := hourOf(w); text != "" {
		w = strings.TrimSuffix(w, " ("+text+")")
	}
	return w
}

// hourOf is the hour's numbers that a removal's text has stored with it, "" if it has none.
func hourOf(w string) (before, numbers string) {
	if i := strings.LastIndex(w, " ("); i > 0 && strings.HasSuffix(w, " already)") {
		return w[:i], w[i+2 : len(w)-1]
	}
	return w, ""
}

// whyRemoval is the last column of a device that waits: what each of its reasons says, the long ones of a refusal and of a lost attribute
// excepted, which stand once below the list, and the change that an approval lets through, which says what the address, transport and key reasons say.
// leftFile is that its source isn't in port49-inventory.yaml any more: the device may well be there still.
func whyRemoval(r inventory.HeldRemoval, limit int, leftFile bool) string {
	var parts []string
	for k, reason := range r.Reasons {
		switch reason {
		case bundle.Refused:
			parts = append(parts, "the policy refuses it now")
		case inventory.AttributeLost:
			parts = append(parts, "lost an attribute that the policy uses")
		case inventory.PlatformChanged: // the row says it: old → new
		case inventory.ReasonAddress, inventory.ReasonTransport, inventory.ReasonKey:
			if r.Change == "" {
				parts = append(parts, shownWhy(r, k))
			}
		case bundle.Removed:
			if leftFile {
				parts = append(parts, "was in "+r.Source)
				continue
			}
			parts = append(parts, shownWhy(r, k))
		default:
			parts = append(parts, shownWhy(r, k))
		}
	}
	if r.Change != "" {
		parts = append(parts, "approving it also gives it "+r.Change) // names of keys and addresses, before the approval
	}
	switch r.Note {
	case inventory.NoteChange:
		parts = append(parts, r.Held)
	case inventory.NoteWaited:
		parts = append(parts, "waited at an earlier sync, and still waits")
	case inventory.NoteNoRecord:
		parts = append(parts, "waits because port49 has no record of the last hour")
	case inventory.NoteUnseen:
		parts = append(parts, fmt.Sprintf("it came up while someone approved another list, and goes with the next sync if it is under the limit (%d%%)", limit))
	}
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), "; ")
}

// kindWords is the word in front of a waiting device: what port49 would do with it.
var kindWords = map[string]string{bundle.Removed: "remove", bundle.Refused: "refuse", bundle.NoAddress: "no address", bundle.NoLogin: "no login",
	inventory.AttributeLost: "lost attribute", inventory.PlatformChanged: "platform", inventory.ReasonMoved: "move"}

// removalKind is the word for a device that waits: a moved one says so first, for it comes from another source; any other, its first reason.
func removalKind(r inventory.HeldRemoval) string {
	if r.Has(inventory.ReasonMoved) {
		return kindWords[inventory.ReasonMoved]
	}
	if len(r.Reasons) == 0 {
		return "change"
	}
	return cmp.Or(kindWords[r.Reasons[0]], "change")
}

// whyLines is the cause of each kind of waiting device that has one in words, once each, at most three: which attribute was lost, or
// what the policy says of a refused device. They are what a person needs to see which edit it was.
func whyLines(res inventory.Result) []string {
	var out []string
	for _, r := range res.HeldRemovals {
		for k, reason := range r.Reasons {
			if w := shownWhy(r, k); (reason == bundle.Refused || reason == inventory.AttributeLost || reason == inventory.PlatformChanged) && w != "" && !slices.Contains(out, w) && len(out) < 3 {
				out = append(out, w)
			}
		}
	}
	return out
}

// printHeld prints what an approval let through, the devices that could not be held any longer, and what waits for approval, as the
// command name words it.
func printHeld(w io.Writer, res inventory.Result, full bool, name string, st termstyle.Style) {
	printApproved(w, res, st)
	for _, l := range res.Released {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(l))
	}
	if res.KeysReplaced != "" {
		fmt.Fprintf(w, "%s\n", inventory.Printable(res.KeysReplaced))
	}
	if len(res.StillHeld) > 0 {
		fmt.Fprintf(w, "%s\n", inventory.Printable(inventory.StillHeldLine(res.StillHeld, res.AllowWith)))
	}
	printWaiting(w, res, full, name, st)
}

// kindLabel is the word for a reason in the list of what an approval did.
var kindLabel = map[string]string{bundle.Removed: "removed", bundle.Refused: "refused", bundle.NoAddress: "no address", bundle.NoLogin: "no login",
	inventory.AttributeLost: "lost an attribute", inventory.PlatformChanged: "platform", inventory.ReasonMoved: "moved", "": "changed"}

// approvedKind is the reason that an approved device is listed under: a moved one says so first, any other its first reason.
func approvedKind(r inventory.HeldRemoval) string {
	if r.Has(inventory.ReasonMoved) {
		return inventory.ReasonMoved
	}
	if len(r.Reasons) == 0 {
		return "" // kindLabel[""] is "changed"
	}
	return r.Reasons[0]
}

// printApproved prints what the approval did, each device once, and which named devices are back in their source. A device is told to be
// changed only if its new address, transport or key is in force after this sync: the entries and changes in the result are only those.
func printApproved(w io.Writer, res inventory.Result, st termstyle.Style) {
	each := map[string]bool{}
	for _, r := range res.ApprovedRemovals {
		each[r.Device] = true
	}
	for _, c := range res.Allowed {
		each[c.Device] = true
	}
	if n := len(each); n > 0 {
		fmt.Fprintf(w, "\n%s\n", st.Green(fmt.Sprintf("Approved: %s", devicesOf(n))))
		width := len("changed")
		order := []string{bundle.Removed, bundle.Refused, bundle.NoAddress, bundle.NoLogin, inventory.AttributeLost, inventory.PlatformChanged, inventory.ReasonMoved, ""}
		for _, r := range res.ApprovedRemovals {
			if slices.Contains(order, approvedKind(r)) {
				width = max(width, len(kindLabel[approvedKind(r)]))
			}
		}
		for _, reason := range order {
			var names []string
			for _, r := range res.ApprovedRemovals {
				if approvedKind(r) == reason && (reason != "" || r.Change == "") { // one with a change is in the line below
					names = append(names, r.Device)
				}
			}
			if len(names) > 0 {
				fmt.Fprintf(w, "  %-*s  %s\n", width, kindLabel[reason], inventory.Printable(upTo(names, waitingLines)))
			}
		}
		var gets []string // the devices that an approval gave another address, key or transport
		for _, r := range res.ApprovedRemovals {
			if r.Change != "" {
				gets = append(gets, r.Device)
			}
		}
		for _, c := range res.Allowed {
			if !slices.ContainsFunc(res.ApprovedRemovals, func(r inventory.HeldRemoval) bool { return r.Device == c.Device }) {
				gets = append(gets, c.Device)
			}
		}
		if len(gets) > 0 {
			slices.Sort(gets)
			fmt.Fprintf(w, "  %-*s  %s\n", width, "changed", inventory.Printable(upTo(gets, waitingLines)))
			if key, address := inventory.ApprovalAsks(res.Allowed, res.ApprovedRemovals); key || address {
				fmt.Fprintln(w, inventory.AfterApproval(key, address))
			}
		}
	}
	for _, d := range res.Back {
		fmt.Fprintf(w, "%s is back in its source, so it stays.\n", inventory.Printable(d))
	}
}

func devicesOf(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// upTo is up to n names, and how many more.
func upTo(names []string, n int) string {
	if len(names) > n {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:n], ", "), len(names)-n)
	}
	return strings.Join(names, ", ")
}

// printWaiting prints the removals and changes that wait for approval, why they wait, and what to do. A plain sync lists up to ten
// of them; a dry run, and full, every one.
func printWaiting(w io.Writer, res inventory.Result, full bool, name string, st termstyle.Style) {
	each := map[string]bool{}
	for _, c := range res.Held {
		each[c.Device] = true
	}
	for _, r := range res.HeldRemovals {
		each[r.Device] = true
	}
	total := len(each) // a device that waits for two reasons is one device
	if total == 0 {
		return
	}
	type row struct{ kind, device, rest string }
	var rows []row
	kindWidth, width := 0, 0
	for _, r := range res.HeldRemovals { // each device once, its first reason first, then the others
		platform := r.Platform
		if r.Has(inventory.PlatformChanged) && r.PlatformNow != "" {
			platform += " → " + r.PlatformNow
		}
		rest := strings.TrimSpace(platform + "  " + r.Addresses)
		text := strings.TrimSpace(rest + "  " + whyRemoval(r, res.RemovalLimit, res.LeftFile(r)))
		rows = append(rows, row{removalKind(r), r.Device, text})
		kindWidth, width = max(kindWidth, len(removalKind(r))), max(width, len(r.Device))
	}
	for _, c := range res.Held {
		rows = append(rows, row{"change", c.Device, c.Text()})
		kindWidth, width = max(kindWidth, len("change")), max(width, len(c.Device))
	}
	fmt.Fprintf(w, "\n%s\n", st.Bold(st.Yellow("Waiting for approval: "+devicesOf(total))))
	shown := rows
	if cut := !full && !res.DryRun && len(rows) > waitingLines; cut {
		shown = rows[:waitingLines]
	}
	for _, r := range shown {
		fmt.Fprintf(w, "  %-*s  %-*s  %s\n", kindWidth, r.kind, width, inventory.Printable(r.device), inventory.Printable(r.rest))
	}
	if len(shown) < len(rows) {
		fmt.Fprintf(w, "  ... and %d more. To see all: %s --dry-run\n", len(rows)-len(shown), name)
	}
	if res.DryRun && len(rows) > waitingLines {
		fmt.Fprintf(w, "%s\n", waitingTotal(res))
	}
	fmt.Fprintln(w)
	for _, said := range whyLines(res) {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(said))
	}
	for _, line := range limitLines(res) {
		fmt.Fprintln(w, line)
	}
	// A short list that only waits for someone has its sentence below; the others say why they wait.
	if why := inventory.WhyChangesWait(len(res.Held), res.ChangeLimit, res.ChangeCountLost); len(res.Held) > 0 &&
		(len(res.Held) > res.ChangeLimit || res.ChangeLimit == 0 || res.ChangeCountLost) {
		fmt.Fprintf(w, "%s.\n", why)
	}
	if len(res.Held) > 0 || slices.ContainsFunc(res.HeldRemovals, func(r inventory.HeldRemoval) bool { return r.Note != inventory.NoteUnseen }) {
		fmt.Fprintln(w, "Until someone approves, these devices stay as they were, and logins on them go on.")
	} else {
		fmt.Fprintln(w, "Until then these devices stay as they were, and logins on them go on.")
	}
	if slices.ContainsFunc(res.HeldRemovals, func(r inventory.HeldRemoval) bool { return r.Has(inventory.PlatformChanged) }) {
		fmt.Fprintln(w, "After you approve, port49 answers each by its new platform: other privilege levels and commands, and logins may be refused.")
	}
	if key, address := inventory.ApprovalAsks(res.Held, res.HeldRemovals); key || address {
		fmt.Fprintln(w, inventory.AfterApproval(key, address))
	}
	for _, l := range halfLines(res) {
		fmt.Fprintf(w, "%s\n", inventory.Printable(l))
	}
	for i, c := range res.Claims {
		if i == waitingLines && !res.DryRun && !full {
			fmt.Fprintf(w, "  ... and %d more addresses. To see all: %s --dry-run\n", len(res.Claims)-i, name)
			break
		}
		fmt.Fprintf(w, "  %s\n", inventory.Printable(c.Line()))
	}
	fmt.Fprintln(w)
	first := rows[0].device
	where := res.WhereToUndo()
	undo, gone := strings.Join(where.In, " and "), where.GoneLine()
	if undo == "" && gone == "" {
		undo = "your source of truth"
	}
	if slices.ContainsFunc(res.HeldRemovals, func(r inventory.HeldRemoval) bool { return r.Has(inventory.PlatformChanged) }) {
		undo += ", or in platform_aliases in port49-inventory.yaml"
	}
	only := "Add --device " + first + "."
	if slices.ContainsFunc(res.HeldRemovals, func(r inventory.HeldRemoval) bool { return r.FirstRemoval() != "" }) {
		only += " A stolen device goes out at once that way."
	}
	if res.ConfigEdited { // the running service would judge an approval with the old file
		fmt.Fprintf(w, "Right?         Restart the service, then run the dry run again for an ID.\n")
	} else if !changeID.MatchString(res.HeldID) {
		// What the line below would tell a person to paste into a shell.
		fmt.Fprintln(w, "Right?         The answer has no ID that port49 can approve, so no approve command is shown. "+
			dryRunAgain(name, res.DryRun)+"; if it says this again, tell whoever runs port49: the service may be misconfigured or broken into.")
	} else {
		fmt.Fprintf(w, "Right?         %s --approve %s\n", name, res.HeldID)
		if shellName.MatchString(first) { // a device list takes more than a name that is safe to paste
			fmt.Fprintf(w, "Only one?      %s\n", inventory.Printable(only))
		}
	}
	label := "Not planned?"
	if undo != "" {
		text := "Undo it in " + undo + ". The next sync clears it."
		if res.ConfigEdited {
			text = "Undo it in port49-inventory.yaml or in " + undo + ", then run the dry run again."
		}
		fmt.Fprintf(w, "%s   %s\n", label, inventory.Printable(text))
		label = strings.Repeat(" ", len(label))
	}
	if gone != "" {
		end := ". The next sync then clears it."
		if res.ConfigEdited {
			end = ", then run the dry run again."
		}
		fmt.Fprintf(w, "%s   %s\n", label, inventory.Printable(gone+end))
	}
}

// halfLines is a line for each place to look into where half of the devices or more wait: a source that can't be read right looks like that. A
// device that moved, or whose source isn't in port49-inventory.yaml any more, is one for the sources that have to give it now, and counts with the
// devices of both. Each group of sources counts for itself, so that a move from a large source doesn't hide what the new one lost.
func halfLines(res inventory.Result) []string {
	type group struct{ look, from string }
	n, had := map[group]int{}, map[group][]string{}
	for _, r := range res.HeldRemovals {
		if r.FirstRemoval() == "" && !r.Has(inventory.ReasonMoved) && r.Has(inventory.PlatformChanged) && !r.Has(inventory.AttributeLost) {
			continue // an edited platform is no sign of a token that lost a permission
		}
		look, from := cmp.Or(r.To, r.Source), []string{r.Source}
		switch {
		case res.LeftFile(r):
			look = strings.Join(slices.Sorted(slices.Values(res.Sources)), " or ")
			from = append(from, res.Sources...)
		case r.To != "":
			from = append(from, r.To)
		}
		slices.Sort(from)
		g := group{look, strings.Join(from, "\x00")}
		n[g]++
		had[g] = from
	}
	var out []string
	for _, g := range slices.SortedFunc(maps.Keys(n), func(a, b group) int { return cmp.Or(strings.Compare(a.look, b.look), strings.Compare(a.from, b.from)) }) {
		all := 0
		for _, src := range had[g] {
			all += res.SourceDevices[src]
		}
		if all > 0 && n[g]*2 >= all {
			out = append(out, fmt.Sprintf("This is %d of the %d devices of %s. A token that lost a permission, or a wrong filter, looks the same. "+
				"Check in %s first.", n[g], all, andList(had[g]), g.look))
		}
	}
	return out
}

// andList is names as a sentence has them: a, b and c.
func andList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// limitLines says for each cause why devices wait, once: over the limit with the hour's numbers, for removals and for lost attributes each, left of a list
// that waited, the hour without a record, or not seen during an approval.
func limitLines(res inventory.Result) []string {
	var over, overLoss, overPlatform, waited, noRecord, moved bool
	for _, r := range res.HeldRemovals {
		switch r.Note {
		case inventory.NoteOver:
			over = over || r.FirstRemoval() != ""
			overLoss = overLoss || r.Has(inventory.AttributeLost)
			overPlatform = overPlatform || r.Has(inventory.PlatformChanged)
		case inventory.NoteWaited:
			waited = true
		case inventory.NoteNoRecord:
			noRecord = true
		case inventory.NoteMoved:
			moved = true
		}
	}
	var out []string
	hourLines := func(hours map[string]inventory.HourCount, text, tail string, source func(r inventory.HeldRemoval) bool) {
		hours = maps.Clone(hours)
		if hours == nil {
			hours = map[string]inventory.HourCount{}
		}
		for _, r := range res.HeldRemovals { // an answer without the hour's numbers: what waits, of what the source has
			if _, ok := hours[r.Source]; !ok && source(r) {
				hours[r.Source] = inventory.HourCount{Size: res.SourceDevices[r.Source]}
			}
		}
		var parts []string
		for _, src := range slices.Sorted(maps.Keys(hours)) {
			h := hours[src]
			if h.Would == 0 {
				for _, r := range res.HeldRemovals {
					if r.Source == src && source(r) {
						h.Would++
					}
				}
			}
			parts = append(parts, fmt.Sprintf(text, h.Would, h.Size, inventory.Printable(src), h.Gone))
		}
		out = append(out, upTo(parts, 3)+fmt.Sprintf(tail, res.RemovalLimit))
	}
	if over {
		hourLines(res.RemovalHours, "%d of %d devices of %s would be gone within an hour; %d are gone already", ". port49 removes at most %d%% without asking.", func(r inventory.HeldRemoval) bool {
			return r.Note == inventory.NoteOver && r.FirstRemoval() != ""
		})
	}
	if overLoss || overPlatform {
		text, tail := "%d of %d devices of %s would lose an attribute that your policy uses; %d lost one already within the hour", ". port49 lets at most %d%% of them lose one without asking."
		switch {
		case overLoss && overPlatform:
			text, tail = "%d of %d devices of %s would lose an attribute that your policy uses or get another platform; %d did already within the hour", ". port49 lets at most %d%% of them do so without asking."
		case overPlatform:
			text, tail = "%d of %d devices of %s would get another platform; %d did already within the hour", ". port49 lets at most %d%% of them do so without asking."
		}
		hourLines(res.LossHours, text, tail, func(r inventory.HeldRemoval) bool {
			return r.Note == inventory.NoteOver && (r.Has(inventory.AttributeLost) || r.Has(inventory.PlatformChanged))
		})
	}
	if moved {
		out = append(out, "A device that comes from another source waits if its addresses, transport or key are another, or if it loses a login or an attribute: another source could have taken it over.")
	}
	// At a later sync the hour's numbers are the ones the entries began to wait with, and stand here once, not in every row.
	var began []string
	for _, r := range res.HeldRemovals {
		if r.Note == inventory.NoteOver {
			continue
		}
		for _, w := range r.Why {
			if _, numbers := hourOf(w); numbers != "" && !slices.Contains(began, numbers) {
				began = append(began, numbers)
			}
		}
	}
	if len(began) > 0 {
		out = append(out, "When they began to wait: "+strings.Join(began[:min(3, len(began))], "; ")+".")
	}
	if waited {
		out = append(out, "Some of them waited at an earlier sync: they wait until someone approves or undoes them, however few they are now.")
	}
	if noRecord {
		out = append(out, "port49 has no record of the last hour, so every removal waits for an hour.")
	}
	return out
}

// waitingTotal is the count of a long list again, for the end of a screen: how many devices from which source, and by platform.
func waitingTotal(res inventory.Result) string {
	bySource, byPlatform := map[string]int{}, map[string]int{}
	for _, r := range res.HeldRemovals {
		bySource[r.Source]++
		byPlatform[r.Platform]++
	}
	if n := len(res.Held); n > 0 {
		byPlatform["changed key, transport or address"] += n
	}
	var from, plat []string
	for _, src := range slices.Sorted(maps.Keys(bySource)) {
		from = append(from, fmt.Sprintf("%d from %s", bySource[src], inventory.Printable(src)))
	}
	for _, p := range slices.Sorted(maps.Keys(byPlatform)) {
		plat = append(plat, fmt.Sprintf("%s %d", inventory.Printable(p), byPlatform[p]))
	}
	line := devicesOf(len(res.HeldRemovals)+len(res.Held)) + ": "
	if len(from) > 0 {
		line += strings.Join(from, ", ") + ". "
	}
	return line + "By platform: " + strings.Join(plat, ", ")
}

// printApproval is the first line of an approval that let nothing through: why, and what is left. An ID whose devices are all gone is
// no failure, since that is what the admin wanted. One whose devices still wait with another record is, since they were not approved.
func printApproval(w io.Writer, res inventory.Result) {
	list := inventory.Printable(res.Approving)
	switch res.Approval {
	case inventory.ApprovalGone:
		them, are := fmt.Sprintf("The %d devices", res.ApprovingDevices), "are"
		if res.ApprovingDevices == 1 {
			them, are = "The device", "is"
		}
		if len(res.Held)+len(res.HeldRemovals) == 0 {
			fmt.Fprintf(w, "Already approved: %s on list %s %s already gone, so there was nothing left to approve.\n", strings.ToLower(them[:1])+them[1:], list, are)
		} else {
			fmt.Fprintf(w, "%s on list %s %s already gone, so there was nothing left to approve. Another list waits:\n", them, list, are)
		}
	case inventory.ApprovalChanged:
		fmt.Fprintf(w, "The list changed since you looked, so nothing was approved. What waits now has the ID below:\n")
	}
}

// PrintResult is PrintResultAs for the command on the service's host, with no color.
func PrintResult(w io.Writer, res inventory.Result, full bool) int {
	return PrintResultAs(w, res, full, Local, termstyle.Style{})
}

// PrintResultAs is a sync's outcome as the command name prints it, and its exit code (Code). Every string is the service's, so
// each is printed through inventory.Printable. full lists every device port49 can't serve, after the lines that sum them up. st says
// whether there is color: only in a terminal.
func PrintResultAs(w io.Writer, res inventory.Result, full bool, name string, st termstyle.Style) int {
	printApproval(w, res)
	if res.ConfigChanged != "" {
		fmt.Fprintf(w, "%s.\n", inventory.Printable(res.ConfigChanged))
	}
	for _, l := range res.Filters {
		fmt.Fprintf(w, "%s\n", inventory.Printable(l))
	}
	switch res.Outcome {
	case "published":
		if res.DryRun {
			fmt.Fprintf(w, "dry run, nothing was published. A sync would publish: %s; %d quarantined\n",
				inventory.Printable(res.Summary), len(res.Quarantined))
		} else {
			fmt.Fprintf(w, "published bundle %d (%s): %s; %d quarantined\n", res.Sequence, inventory.Printable(res.Bundle),
				inventory.Printable(res.Summary), len(res.Quarantined))
		}
		printUnread(w, res)
		printHeld(w, res, full, name, st)
		for _, c := range res.Changes {
			fmt.Fprintln(w, inventory.Printable(c.Line("")))
		}
		if len(res.NoAccess) > 0 {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(bundle.NoAccessLine(res.NoAccess)))
		}
		for _, q := range res.Quarantined {
			fmt.Fprintf(w, "  device %s (%s) is quarantined against the service's policy: %s\n", inventory.Printable(q.Device),
				inventory.Printable(q.Platform), inventory.Printable(q.Cause))
		}
		for _, g := range res.Generic {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(g.Line()))
		}
		for _, l := range res.LostDevices {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(l))
		}
		printNotes(w, res)
		printLeftOut(w, res, full)
		return Code(res)
	case "unchanged":
		switch {
		case res.DryRun && len(res.Held)+len(res.HeldRemovals) > 0:
			fmt.Fprintf(w, "dry run, nothing was published. A sync would hold every change, and bundle %d stays\n", res.Sequence)
		case res.DryRun:
			fmt.Fprintf(w, "dry run: nothing would change, bundle %d is current\n", res.Sequence)
		default:
			fmt.Fprintf(w, "unchanged: bundle %d is current\n", res.Sequence)
		}
		printUnread(w, res)
		printHeld(w, res, full, name, st)
		for _, g := range res.Generic {
			fmt.Fprintf(w, "  %s\n", inventory.Printable(g.Line()))
		}
		printNotes(w, res)
		printLeftOut(w, res, full)
		return Code(res)
	}
	still := "no bundle is published yet"
	if res.Sequence > 0 {
		still = fmt.Sprintf("still publishing bundle %d", res.Sequence)
	}
	switch {
	case res.DryRun && res.Outcome == "failed": // a sync may go on without a source that a dry run needs
		fmt.Fprint(w, "dry run, nothing was published. The dry run ")
	case res.DryRun:
		fmt.Fprint(w, "dry run, nothing was published. A sync would end like this: ")
	}
	fmt.Fprintf(w, "%s; %s: %s\n", inventory.Printable(res.Outcome), still, inventory.Printable(res.Reason))
	printUnread(w, res)
	printNotes(w, res)
	if full {
		for _, l := range res.Duplicates {
			fmt.Fprintf(w, "  more than once: %s\n", inventory.Printable(l))
		}
	}
	return 1
}

// printNotes prints what the sources would say in a sync, which a dry run is the only way to see before it happens.
func printNotes(w io.Writer, res inventory.Result) {
	for _, l := range res.SourceNotes {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(l))
	}
}

// printLeftOut prints the lines that sum up the devices port49 can't serve and, with full, each one.
func printLeftOut(w io.Writer, res inventory.Result, full bool) {
	for _, l := range res.LeftOutSummary {
		fmt.Fprintf(w, "  %s\n", inventory.Printable(l))
	}
	if !full {
		return
	}
	for _, l := range res.LeftOut {
		fmt.Fprintf(w, "  left out: %s\n", inventory.Printable(l))
	}
	for _, l := range res.WithoutAddress {
		fmt.Fprintf(w, "  no address: %s\n", inventory.Printable(l))
	}
}

// shellName is a device name that is safe to paste into a shell: the rule for the
// names port49 hands to ssh.
var shellName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// dryRunAgain says how to get a new answer: "again" only after a dry run.
func dryRunAgain(name string, wasDry bool) string {
	if wasDry {
		return "Run the dry run again"
	}
	return "Run " + name + " --dry-run"
}
