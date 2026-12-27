package sot

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/blanketfish/port49/internal/admission"
)

// kind is what differs between a source's list of devices and its list of virtual machines, besides the fields.
type kind struct {
	graphql string // the query for one entry, by its id
	// path is the REST list, and one and many what a line calls its entries.
	path, one, many string
	// filter is the configuration key of its filter.
	filter string
	// interfaces is the REST list of their interfaces, and interfacePermission the permission it needs.
	interfaces, interfacePermission string
	// place is where the entry's own location sits in it, on a release with a tree of locations.
	place []string
}

var (
	deviceKind = kind{path: "/api/dcim/devices/", graphql: "device", one: "device", many: "devices", filter: "filter", interfaces: "/api/dcim/interfaces/",
		interfacePermission: "dcim.interface", place: []string{"location"}}
	machineKind = kind{path: "/api/virtualization/virtual-machines/", graphql: "virtual_machine", one: "virtual machine", many: "virtual machines",
		filter:     "virtual_machines.filter",
		interfaces: "/api/virtualization/interfaces/", interfacePermission: "virtualization.vminterface",
		place: []string{"cluster", "location"}}
)

// kind is the list p reads.
func (p Profile) kind() kind {
	if p.machines {
		return machineKind
	}
	return deviceKind
}

// netboxMachineHides is L99's: a machine's site and role may really be empty, so each is counted, and a hidden one is
// null without the error a device's gives.
var netboxMachineHides = []related{
	{key: "platform", value: "slug", label: "platform", permission: "dcim.platform", empty: "platform_id=null"},
	{key: "role", value: "slug", label: "role", permission: "dcim.devicerole", empty: "role_id=null"},
	{key: "site", value: "slug", label: "site", permission: "dcim.site", empty: "site_id=null"},
	{key: "tenant", value: "slug", label: "tenant", permission: "tenancy.tenant", empty: "tenant_id=null"},
	{key: "primary_ip4", value: "address", label: "primary IPv4 address", permission: "ipam.ipaddress", empty: "primary_ip4_id=null"},
	{key: "primary_ip6", value: "address", label: "primary IPv6 address", permission: "ipam.ipaddress", empty: "primary_ip6_id=null"},
}

// nautobotMachineHides is L99's. Every machine is in a cluster. Its location is the cluster's, which REST counts and
// doesn't name in the list.
var nautobotMachineHides = func() []related {
	out := []related{
		{key: "cluster", value: "name", label: "cluster", permission: "virtualization.cluster"},
		{key: "location", path: []string{"cluster", "location"}, label: "location", permission: "dcim.location",
			empty: "location__isnull=true"},
	}
	for _, r := range nautobotHides {
		switch r.key {
		case "location":
			continue
		case "role":
			r.empty = "role__isnull=true"
		}
		out = append(out, r)
	}
	return out
}()

// virtualMachines is p for the source's virtual machines, whose list, site and role L99 recorded.
func (p Profile) virtualMachines() Profile {
	p.machines = true
	p.fields = maps.Clone(p.fields)
	p.list = "virtual_machines"
	switch p.Name {
	case NetBox4:
		p.list, p.hides = "virtual_machine_list", netboxMachineHides
		// A virtual machine has a site and a cluster, and no location of its own.
		p.defaultMap = maps.Clone(p.defaultMap)
		delete(p.defaultMap, "location")
	case Nautobot2:
		// REST at depth=1 gives the cluster's location by its id alone.
		p.fields["location.name"] = graphqlOnly("cluster", "location", "name")
		p.hides = nautobotMachineHides
	}
	return p
}

// count is n entries of p's list, such as "1 device".
func (p Profile) count(n int) string {
	if n == 1 {
		return "1 " + p.kind().one
	}
	return fmt.Sprintf("%d %s", n, p.kind().many)
}

// part is one list of a read: its profile and filter, and the name of every entry it gave, kept or not.
type part struct {
	src   *Source
	p     Profile
	names map[string]bool
}

// all is the devices of l, also the ones it leaves out.
func (l listing) all() []admission.Device {
	out := slices.Clone(l.inv.Devices)
	for _, w := range l.inv.Withheld {
		out = append(out, w.Device)
	}
	return out
}

// sameKept is the error for a name that a device and a virtual machine have, if the filters keep both.
func sameKept(a, b listing) error {
	kept := map[string]bool{}
	for _, d := range a.all() {
		kept[d.Name] = d.Name != ""
	}
	var both []map[string]any
	for _, d := range b.all() {
		if kept[d.Name] {
			both = append(both, map[string]any{"name": d.Name})
		}
	}
	names := safeNames(both)
	switch {
	case len(both) == 0:
		return nil
	case len(names) == 0:
		names = []string{"one name that can't be printed"}
	}
	more := ""
	if len(names) > 3 {
		more = fmt.Sprintf(" (%d names in all)", len(names))
	}
	return fmt.Errorf("%s is the name of a device and of a virtual machine%s. port49 knows a device by its name alone, so "+
		"this sync changed nothing. Rename one, or keep one out with filter or virtual_machines.filter.tags",
		strings.Join(names[:min(len(names), 3)], ", "), more)
}

// readMachines is the source's virtual machines, added to l. Either list failing fails the read: half of it would look
// like removals.
func (s *Source) readMachines(ctx context.Context, p Profile, api string, l listing) (listing, error) {
	// A published name that the list of devices keeps is that device's, and no machine loses anything of it.
	s.machines.mu.Lock()
	for _, d := range l.inv.Devices {
		delete(s.machines.published, d.Name)
	}
	s.machines.mu.Unlock()
	s.machines.mu.Lock()
	s.machines.prior = l.seen
	s.machines.mu.Unlock()
	m, err := s.machines.readList(ctx, p.virtualMachines(), api)
	if err != nil {
		return listing{}, err
	}
	if err := sameKept(l, m); err != nil {
		return listing{}, err
	}
	s.machines.sayNoMachine(p, len(m.inv.Devices))
	// A name the machines' places share with the devices' is unset on the devices too.
	for attr, names := range m.seen {
		for _, name := range names.shared() {
			for i, d := range l.inv.Devices {
				if d.Attributes[attr] == name {
					delete(l.inv.Devices[i].Attributes, attr)
					l.inv.Devices[i].Ambiguous = append(l.inv.Devices[i].Ambiguous, attr)
				}
			}
		}
	}
	if m.seen != nil {
		l.seen = m.seen
	}
	l.inv.Devices = append(l.inv.Devices, m.inv.Devices...)
	l.inv.Withheld = append(l.inv.Withheld, m.inv.Withheld...)
	l.parts, l.fail = append(l.parts, m.parts...), append(l.fail, m.fail...)
	return l, nil
}

// sayNoMachine says once that the filter keeps no virtual machine, and again only after it kept one. It's no failure: the first
// one may get its tag tomorrow.
func (s *Source) sayNoMachine(p Profile, kept int) {
	const key = "no virtual machine"
	if kept > 0 {
		s.forget(key)
		return
	}
	product, tags := productName(p.Product), s.cfg.Mapping.Filter.Tags
	text := "virtual_machines.filter keeps no virtual machine. If you expected one, check in " + product + " that the token may view it and " +
		"that it passes the filter"
	if len(tags) > 0 {
		quoted := make([]string, len(tags))
		for i, tag := range tags {
			quoted[i] = strconv.Quote(tag)
		}
		text = fmt.Sprintf("virtual_machines.filter keeps no virtual machine (tags %s). If you expected one, check in %s that the "+
			"token may view it, that it has every tag and passes the rest of the filter", strings.Join(quoted, ", "), product)
		if p.Product != "netbox" {
			text += ", and that virtual machines are among each tag's content types"
		}
	}
	s.noteAs(key, text)
}

// lacks is whether name was in l's last bundle and may be gone: no list of l gives it, or the filters leave out the one
// that does and another list lacks it, which may be where it came from.
func (l listing) lacks(name string, kept map[string]bool) bool {
	return !kept[name] && slices.ContainsFunc(l.parts, func(p part) bool { return !p.names[name] })
}
