package docgen

import (
	"fmt"
	"sort"
	"strings"
)

// Every command on the command reference says where it runs, with the same place names the guides use
// to title their command blocks (docs/superpowers brief, "Where commands run"). A command has one place
// or several; the first is the one its example block is titled with.

// Place is where a command runs: the title a code block gets, and the words the "Run it on:" line uses.
type Place struct{ Title, Phrase string }

// The places a command block may name. A place that is not in this list is not invented: it is added
// here and to the docs brief together.
var (
	onWorkstation  = Place{"On your computer", "your computer"}
	inPolicyRepo   = Place{"On your computer, in your policy folder", "your computer, in your policy folder"}
	onAgentHost    = Place{"Where your job runs", "the machine your job runs on"}
	onPort49d      = Place{"On the port49d server", "the port49d server"}
	onBroker       = Place{"On the broker server", "the broker server"}
	onInventory    = Place{"On the inventory server", "the inventory server"}
	onKubeAndHelm  = Place{"Where you run kubectl and helm", "the machine where you run kubectl and helm"}
	onEtcd         = Place{"On an etcd server", "an etcd server"}
	onPort49dAndBr = Place{"On the port49d and broker servers", "the port49d server and the broker server"}
)

// allPlaces is every place a code block's title may name, with the titles the guides add to them.
var allPlaces = []Place{onWorkstation, inPolicyRepo, onAgentHost, onPort49d, onBroker, onInventory, onKubeAndHelm,
	onEtcd, onPort49dAndBr, {"On the device", ""}, {"On your CA", ""}, {"In the port49 folder", ""}}

// PlaceUse is one place a command runs, and when, if that is not always.
type PlaceUse struct {
	Place Place
	When  string
}

func at(p Place) []PlaceUse { return []PlaceUse{{Place: p}} }

// commandPlaces is where each command runs. The commands of a server program run on that server; the
// client's policy and inventory commands read files, so they run where those files are.
var commandPlaces = func() map[string][]PlaceUse {
	m := map[string][]PlaceUse{}
	for _, c := range []string{"version", "login", "token", "refresh", "logout", "identity", "ssh", "inventory sync", "inventory export",
		"hwkey setup", "hwkey status", "revoke", "directory forget", "directory reset-second-factor", "directory unlock",
		"directory import-enrollments"} {
		m["port49 "+c] = at(onWorkstation)
	}
	for _, c := range []string{"workload token", "workload identity"} {
		m["port49 "+c] = at(onAgentHost)
	}
	for _, c := range []string{"policy test", "policy replay", "policy diff", "access review", "grants remove", "platform list",
		"platform show", "platform export", "platform upgrade", "devices check-config", "devices capabilities",
		"keys show"} {
		m["port49 "+c] = at(inPolicyRepo)
	}
	m["port49 explain"] = []PlaceUse{{inPolicyRepo, ""}, {onWorkstation, "without --policy and --inventory, to ask the broker"}}
	m["port49 keys status"] = []PlaceUse{{onWorkstation, ""}, {inPolicyRepo, "with log files"}}
	m["port49 inventory diff"] = []PlaceUse{{inPolicyRepo, ""}, {onWorkstation, "with --service"}}

	for _, c := range []string{"port49d", "port49d check-config", "port49d export-enrollments", "port49d healthcheck",
		"port49d init-enrollments", "port49d init-issuing-ca", "port49d init-revocations", "port49d inventory", "port49d inventory compare", "port49d key", "port49d key diagnose",
		"port49d revoke", "port49d rotate-issuing-ca", "port49d store-status"} {
		m[c] = at(onPort49d)
	}
	m["port49d store-roles"] = []PlaceUse{{onPort49d, "it prints the commands, and you run them on an etcd server as etcd's root user"}}
	m["port49d key encryption"] = []PlaceUse{{onPort49d, "to make the key"},
		{onBroker, "and every other host that uses the same store, with --import"},
		{onKubeAndHelm, "for a Helm install"}}
	m["port49d key device"] = []PlaceUse{{onPort49d, ""}, {onKubeAndHelm, "for a Helm install"}}
	m["port49d key inventory"] = []PlaceUse{{onInventory, ""}, {onKubeAndHelm, "for a Helm install"}}
	for _, c := range []string{"", " new", " stage", " switch", " finish"} {
		m["port49d key issuing-ca"+c] = at(onKubeAndHelm)
	}

	for _, c := range []string{"port49-broker", "port49-broker check-config", "port49-broker export-enrollments",
		"port49-broker forget-issuing-ca", "port49-broker healthcheck", "port49-broker init-enrollments", "port49-broker init-issuing-ca",
		"port49-broker revoke", "port49-broker rotate-issuing-ca", "port49-broker store-status"} {
		m[c] = at(onBroker)
	}
	for _, c := range []string{"port49-inventory", "port49-inventory check-config", "port49-inventory healthcheck",
		"port49-inventory sync"} {
		m[c] = at(onInventory)
	}
	return m
}()

// PlacesOf is where a command runs, or nothing if the table has no entry for it.
func PlacesOf(name string) []PlaceUse { return commandPlaces[name] }

// placeLines are the commands whose two places read better as two sentences than as a bracket.
var placeLines = map[string]string{
	"port49 keys status": "Run it on: your computer. With log files, run it in your policy folder.",
}

// runItOn is the line under a command's description: the usual place first, the exceptions in brackets.
func runItOn(name string) string {
	us := commandPlaces[name]
	if len(us) == 0 {
		return ""
	}
	if line, ok := placeLines[name]; ok {
		return line
	}
	one := func(u PlaceUse) string {
		if u.When == "" {
			return u.Place.Phrase
		}
		return u.Place.Phrase + ", " + u.When
	}
	out := "Run it on: " + us[0].Place.Phrase
	if len(us) == 1 && us[0].When != "" {
		out += " (" + us[0].When + ")"
	}
	if len(us) > 1 {
		var rest []string
		for _, u := range us[1:] {
			rest = append(rest, one(u))
		}
		out += " (" + strings.Join(rest, "; ") + ")"
	}
	return out + "."
}

// checkPlaces is the drift the page build fails on: a command with no place, a place for no command, or
// a place the docs brief does not list.
func checkPlaces(cs []Command) error {
	known := map[string]bool{}
	for _, p := range allPlaces {
		known[p.Title] = true
	}
	have := map[string]bool{}
	var problems []string
	for _, c := range cs {
		have[c.Name] = true
		us := commandPlaces[c.Name]
		if len(us) == 0 {
			problems = append(problems, "no place for "+c.Name)
		}
		for _, u := range us {
			if !known[u.Place.Title] || u.Place.Phrase == "" {
				problems = append(problems, c.Name+" runs on a place the brief does not list: "+u.Place.Title)
			}
		}
	}
	for n := range commandPlaces {
		if !have[n] {
			problems = append(problems, "a place for "+n+", which is not a command")
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("commandplaces.go: %s", strings.Join(problems, "; "))
}

// PlaceTitles is every title a command block may have, without what a guide adds after a comma.
func PlaceTitles() []string {
	var out []string
	for _, p := range allPlaces {
		out = append(out, p.Title)
	}
	return out
}

// CommandsWithAPlace is every command that has an entry in the command reference, such as "port49 policy test".
func CommandsWithAPlace() []string {
	var out []string
	for name := range commandPlaces {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
