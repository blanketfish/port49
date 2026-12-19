package main

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/keyset"
	"github.com/blanketfish/port49/internal/keystatus"
)

// keysNow is the clock the key commands read a version's state by; tests
// fix it.
var keysNow = time.Now

// statusKeys is each key's versions in the roles they hold at now.
func statusKeys(sets map[string]keyset.Set, now time.Time) []keystatus.Key {
	var out []keystatus.Key
	for _, ref := range keyset.Sorted(sets) {
		ks := sets[ref]
		k := keystatus.Key{Ref: ref, Versions: []keystatus.Version{{Number: ks.Current.Version, State: "current"}}}
		for _, v := range ks.Accept {
			state := "accept"
			if !v.RetireAt.IsZero() && !now.Before(v.RetireAt) {
				state = "retired"
			}
			k.Versions = append(k.Versions, keystatus.Version{Number: v.Version, State: state, RetireAt: v.RetireAt})
		}
		for _, v := range ks.Retired {
			k.Versions = append(k.Versions, keystatus.Version{Number: v.Version, State: "retired"})
		}
		out = append(out, k)
	}
	return out
}

// keysStatus is `port49 keys status` (spec §10, §12).
func keysStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 keys status", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	since := fs.Duration("since", 0, "Read only this much of the log, counted back from its newest record, such as 24h. "+
		"Default: all of it.")
	list := fs.Bool("list", false, "Print only the names of the devices whose key version the log doesn't show, one a "+
		"line. Log in to each once, then run this again. An empty list doesn't mean every device has the new key.")
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	if code := needsLog(fs, &files, *since); code != 0 {
		return code
	}
	p, err := files.load()
	if err != nil {
		fmt.Fprintln(stderr, "port49 keys status:", err)
		return 1
	}
	if !p.KeysDeclared() {
		fmt.Fprintln(stderr, "port49 keys status: the policy declares no keys: block; a port49d with no policy keeps "+
			"its keys in port49d.yaml, and keys status reads only a policy's")
		return 1
	}
	recs, gaps, err := readLogs(fs.Args())
	if err != nil {
		fmt.Fprintln(stderr, "port49 keys status:", err)
		return 1
	}
	opt := keystatus.Options{Now: keysNow()}
	if *since > 0 && len(recs) > 0 {
		newest := recs[0].TS
		for _, r := range recs {
			if r.TS.After(newest) {
				newest = r.TS
			}
		}
		opt.From = newest.Add(-*since)
	}
	var devices []keystatus.Device
	var hide redacting // a refusal quotes the policy's key groups
	hide.learn(p)
	for _, d := range p.Devices() {
		r, _ := p.Admitted(d.Name)
		why := r.Refused
		// A quarantined device's connection is closed unread too (§10).
		if cause, bad := p.Quarantined(d.Name, opt.Now); bad && why == "" {
			why = "quarantined: " + cause
			if d.Platform == "" {
				why = "has no platform in the inventory"
			}
		}
		why = hide.redact(why)
		if d.EffectiveTransport() == admission.TransportTLS {
			opt.TLS = append(opt.TLS, keystatus.Device{Name: d.Name, Addresses: d.Addresses, Refused: why})
			continue // no key to phase out (decision 50 ruling 3)
		}
		devices = append(devices, keystatus.Device{Name: d.Name, KeyRef: r.KeyRef, Addresses: d.Addresses, Refused: why})
	}
	rep := keystatus.Infer(recs, devices, statusKeys(p.KeySets(), opt.Now), opt)
	for _, g := range gaps {
		rep.Warnings = append(rep.Warnings, g.keyWarning())
	}
	if !*list {
		rep.Write(stdout, opt.Now)
		return 0
	}
	logIn := rep.LogIn()
	for _, name := range logIn {
		fmt.Fprintln(stdout, name)
	}
	for _, warning := range rep.Warnings {
		fmt.Fprintln(stderr, "port49 keys status:", warning) // stdout is a script's input
	}
	// An empty list reads as a finished rotation, and is not one while a
	// device it leaves out is on an old version.
	old := 0
	for _, name := range rep.Old {
		if !slices.Contains(logIn, name) {
			old++
		}
	}
	switch {
	case old == 1:
		fmt.Fprintln(stderr, "port49 keys status: 1 device is still on an old key version and is not in this list, "+
			"because it needs the new key first. Run this without --list to see it.")
	case old > 1:
		fmt.Fprintf(stderr, "port49 keys status: %d devices are still on an old key version and are not in this list, "+
			"because they need the new key first. Run this without --list to see them.\n", old)
	}
	// One whose TLS does not work may have to go back to tcp, and then needs
	// a key that is still accepted.
	if n := rep.OldTLS; n > 0 {
		are, they := "is", "it connects"
		if n > 1 {
			are, they = "are", "they connect"
		}
		who := fmt.Sprintf("%d more", n)
		switch {
		case old == 0 && n == 1:
			who = "1 device on an old key version"
		case old == 0:
			who = fmt.Sprintf("%d devices on an old key version", n)
		}
		fmt.Fprintf(stderr, "port49 keys status: %s %s set to TLS in the inventory. Check that %s over TLS before you "+
			"retire the key.\n", who, are, they)
	}
	refused := 0
	for _, f := range rep.Refused {
		refused += len(f.Devices)
	}
	if refused > 0 {
		devices, are, they := "1 device", "it is", "It"
		if refused > 1 {
			devices, are, they = fmt.Sprintf("%d devices", refused), "they are", "They"
		}
		fmt.Fprintf(stderr, "port49 keys status: port49d refuses %s, and %s not in this list, because a login through "+
			"port49 can't work there. %s may still have an old key, so don't retire it yet. Run this without --list to see why.\n",
			devices, are, they)
	}
	if rep.Unnamed {
		fmt.Fprintln(stderr, "port49 keys status: an old key version counts as in use by a device this list can't name. "+
			"Run this without --list to see it.")
	}
	return 0
}

// keysShow is `port49 keys show` (spec §12): which key_ref a device matches,
// by which tier and group, and which version to provision. It never renders
// the secret.
func keysShow(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("port49 keys show", flag.ContinueOnError)
	setHelp(fs, stderr)
	var files policyFiles
	files.register(fs)
	if err := cmdhelp.Parse(fs, args); err != nil {
		return 2
	}
	switch {
	case files.missing():
		return needsFiles(fs)
	case fs.NArg() == 0:
		return cmdhelp.Wrong(fs, "name the device")
	case fs.NArg() > 1:
		return cmdhelp.Wrong(fs, "%s", cmdhelp.Extra(fs, 1))
	}
	p, err := files.load()
	if err != nil {
		fmt.Fprintln(stderr, "port49 keys show:", err)
		return 1
	}
	if !p.KeysDeclared() {
		fmt.Fprintln(stderr, "port49 keys show: the policy declares no keys: block, so port49d refuses it "+
			"(decision 53 ruling 3); add the key sets beside key_groups, or `keys: {}` for a fleet all on TLS")
	}
	name := fs.Arg(0)
	r, ok := p.Admitted(name)
	if !ok {
		fmt.Fprintf(stderr, "port49 keys show: device %q is not in the inventory\n", name)
		return 1
	}
	if r.Refused != "" {
		fmt.Fprintf(stdout, "%s: refused admission: %s\n", name, r.Refused)
		return 1
	}
	if r.Device.EffectiveTransport() == admission.TransportTLS {
		fmt.Fprintf(stdout, "%s: transport tls (RFC 9887): no shared key; its credential is its certificate\n", name)
		return 0
	}
	as, _ := p.KeyAssignment(name)
	fmt.Fprintf(stdout, "%s: key_ref %s, by the %s tier (%s)\n", name, r.KeyRef, as.Tier, as.Group)
	if ks, ok := p.KeySets()[r.KeyRef]; ok {
		fmt.Fprintf(stdout, "  provision version %d (current)\n", ks.Current.Version)
		now := keysNow()
		for _, v := range ks.Accept {
			if !v.RetireAt.IsZero() && !now.Before(v.RetireAt) {
				fmt.Fprintf(stdout, "  version %d retired: retire_after %s has passed, so it admits none\n",
					v.Version, v.RetireAfter)
				continue
			}
			line := fmt.Sprintf("  also accepted: version %d", v.Version)
			if v.RetireAfter != "" {
				line += ", retire_after " + v.RetireAfter
			}
			fmt.Fprintln(stdout, line)
		}
	}
	fmt.Fprintln(stdout, "  the secret is not shown: rendering it is a separately authorized operation this build "+
		"does not offer (spec §12)")
	return 0
}
