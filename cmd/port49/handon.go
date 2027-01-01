package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/printsafe"
)

// What the broker sends for a device is handed on to ssh, to the operator's
// ssh_config (which expands %h and %r into commands and file names), and to
// jobs that put it in a shell or a path. These are the checks every command
// that hands it on makes; clients/python/src/port49/hostkeys.py holds the same
// rules for the Python library and the Ansible lookup.

// sshUsernameRule is what a device username may be: ASCII letters, digits and
// . _ - @ + , the first a letter, a digit or _.
var sshUsernameRule = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@+-]*$`)

// dataUsernameRule is what an answer that only hands a username on may carry: the
// rule above, and two forms that a policy allows and an operator's directory may
// hold: an apostrophe inside a name (o'brien) and one '$' as its last character
// (svc_backup$). Where ssh is started, the strict rule stays.
var dataUsernameRule = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9._@+-]|'[A-Za-z0-9._@+-])*\$?$`)

// dataUsername reports whether u can be in an answer that only hands it on.
func dataUsername(u string) bool { return dataUsernameRule.MatchString(u) }

// sshAddress reports whether a is an IP address that can be handed to ssh as
// HostName: ssh expands %h to it in the operator's ProxyCommand, ProxyJump and
// Match exec, and netip takes any text as a zone, so the zone is held to an
// interface name by itself.
func sshAddress(a string) bool {
	ip, err := netip.ParseAddr(a)
	return err == nil && admission.PlainZone(ip.Zone())
}

// sshUsername reports whether u can be handed to ssh after -l and to %r in the
// operator's ssh_config.
func sshUsername(u string) bool { return sshUsernameRule.MatchString(u) }

// badUsernameRune is the first character of u that the rule does not take, and
// whether it is the first character of u.
func badUsernameRune(u string, data bool) (r rune, first bool) {
	last := len(u) - 1
	for i, c := range u {
		ok := sshUsernameRule.MatchString("a" + string(c))
		if i == 0 {
			ok = sshUsernameRule.MatchString(string(c))
		}
		if data && i > 0 {
			ok = ok || c == '\'' && i < last && u[i-1] != '\'' && u[i+1] != '\'' && u[i+1] != '$' || c == '$' && i == last
		}
		if !ok {
			return c, i == 0
		}
	}
	return utf8.RuneError, false
}

// handOn is why a mint answer is not handed on, in words for a person and for
// a job's --json answer.
type handOn struct {
	code  string // the item code a --json answer carries (the broker's item vocabulary, never a reason code)
	what  string // what is wrong, for --json too: never the refused text
	shown string // the refused text, made safe, for a terminal only; "" for none
	todo  string // what to do
}

// said is what is wrong, with the refused text after it.
func (h *handOn) said() string {
	if h.shown == "" {
		return h.what
	}
	return h.what + " (" + h.shown + ")"
}

// detail is the sentence a --json answer carries.
func (h *handOn) detail() string { return h.what + ". " + h.todo }

const brokerMayBeBroken = "Tell whoever runs port49: the broker may be misconfigured or broken into."

// handOnRefusal is why item's device name, address or username cannot be handed
// on, or nil when all three can. Only a text that no honest broker sends says
// the broker may be broken into: a device without an address, and a username
// the policy allows but ssh does not take, are the configuration's to change.
func handOnRefusal(item api.MintItem) *handOn { return refusal(item, "", false) }

// dataHandOnRefusal is handOnRefusal for an answer that only hands the fields on
// (`port49 token --json`, `port49 workload token`): the username may also hold
// the two forms dataUsernameRule takes, and a device name the caller typed
// themselves (asked) is theirs. A job's sweep names none, so asked is "" there.
func dataHandOnRefusal(item api.MintItem, asked string) *handOn { return refusal(item, asked, true) }

func refusal(item api.MintItem, asked string, data bool) *handOn {
	device := printsafe.Line(item.Device, 64)
	username := sshUsername
	allowed := "Usernames may hold letters, digits and '.', '_', '-', '@' and '+', and start with a letter, a digit or '_'."
	if data {
		username = dataUsername
		allowed = "Usernames may hold letters, digits and '.', '_', '-', '@' and '+', and start with a letter, a digit or '_'; " +
			"an apostrophe inside the name and one '$' at its end are also handed on."
	}
	switch {
	case item.Device != "" && !sshName(item.Device) && (asked == "" || item.Device != asked):
		return &handOn{code: "device_unconfigured", what: "the device list names a device that port49 does not hand on",
			shown: strconv.Quote(device), todo: "Rename it in the device list: letters, digits, '.', '_' and '-', " +
				"starting with a letter or a digit."}
	case item.Address == "":
		return &handOn{code: "device_unconfigured", what: "port49 has no address for " + device,
			todo: "Tell whoever runs port49: the device needs an address in the device list (your source of truth, " +
				"or the inventory file)."}
	case !sshAddress(item.Address):
		return &handOn{code: "broker_error", what: "the broker sent an address for " + device + " that is not an IP address",
			shown: strconv.Quote(printsafe.Line(item.Address, 64)), todo: brokerMayBeBroken}
	case item.Username == "":
		return &handOn{code: "broker_error", what: "the broker sent no username for " + device, todo: brokerMayBeBroken}
	case !username(item.Username):
		r, first := badUsernameRune(item.Username, data)
		why := "the character " + strconv.QuoteToASCII(string(r))
		if first {
			why = "the first character " + strconv.QuoteToASCII(string(r))
		}
		return &handOn{code: "attribute_unsafe", what: "the username for " + device + " has a character ssh does not take",
			shown: fmt.Sprintf("%s: %s", strconv.Quote(printsafe.Line(item.Username, 64)), why),
			todo:  allowed + " Tell whoever runs port49: the policy sets the name, so change it there."}
	}
	return nil
}
