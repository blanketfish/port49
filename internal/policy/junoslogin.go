package policy

import (
	"fmt"
	"slices"

	"github.com/blanketfish/port49/internal/engine"
	"github.com/blanketfish/port49/internal/platform"
)

// JunosLoginsRefused names each platform that the policy defines from nothing,
// that a device has, and that uses an attribute only Junos has (spec §12). The
// services a session may ask for are known for the platforms port49 ships and
// for variants of them, so such a platform accepts `shell` alone, and Junos
// asks for `junos-exec`: every login there is refused, though the policy loads
// and its tests pass. A report and not a failure, since `set system
// tacplus-options service-name shell` makes it right.
func (p *Policy) JunosLoginsRefused() []Finding {
	const junos = "juniper_junos"
	devices := map[string]int{}
	for _, d := range p.env.Devices {
		devices[d.Platform]++
	}
	asks, accepts := platform.SessionServices(junos)[0], platform.SessionServices("")[0]
	var out []Finding
	for _, name := range sortedKeys(p.overrides) {
		if devices[name] == 0 || platform.Known(p.WirePlatform(name)) || !p.usesJunosAttribute(name) {
			continue
		}
		msg := fmt.Sprintf("platform %s (%s) accepts only logins that ask for the service %s. Junos asks for %s, so "+
			"port49 refuses every login there, unless you changed service-name on the devices to %s. To accept Junos's "+
			"own service, add based_on: %s to the platform.", platform.Quoted(name, 100), plural(devices[name], "device"),
			accepts, asks, accepts, junos)
		if set, ok := p.builtinSet(p.set); ok && set[junos].Projected() {
			msg += fmt.Sprintf(" With platform set %s the devices then get other replies, so read %s first.", p.set, JunosSetPage)
		}
		out = append(out, Finding{Kind: FindingJunosLoginsRefused, Message: msg})
	}
	return out
}

// usesJunosAttribute reports whether the platform's adapter lists an attribute
// of a Junos login class, or a role or a grant sends it one by its name.
func (p *Policy) usesJunosAttribute(name string) bool {
	of := platform.ProjectionAttributes(platform.ProjectionJunosRegex)
	named := func(n string) bool { return platform.ContainsName(of, n) }
	if d := p.dialect(name); slices.ContainsFunc(d.PrivilegeAttributes, named) || slices.ContainsFunc(d.AcceptedAttributes, named) {
		return true
	}
	sent := func(attrs map[string][]string) bool {
		return slices.ContainsFunc(attrs[name], func(a string) bool { return named(engine.AttributeName(a)) })
	}
	for _, r := range p.roles {
		if sent(r.Attributes) {
			return true
		}
	}
	return slices.ContainsFunc(p.grants, func(g *Grant) bool { return sent(g.Attributes) })
}
