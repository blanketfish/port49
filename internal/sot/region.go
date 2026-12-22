package sot

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/blanketfish/port49/internal/bundle"
)

// siteTree is one tree of NetBox that a device is in through its site (L99): its key in a site, its REST list, the
// permission that list needs, and what a line calls one.
type siteTree struct{ key, list, permission, one, many string }

var siteTrees = map[string]siteTree{
	"region": {key: "region", list: "/api/dcim/regions/", permission: "dcim.region", one: "region", many: "regions"},
	"group":  {key: "group", list: "/api/dcim/site-groups/", permission: "dcim.sitegroup", one: "site group", many: "site groups"},
}

// treePaths are the map paths that read a tree of a site, in the order a line lists them.
var treePaths = []string{"site.region.top", "site.region.path", "site.group.top", "site.group.path"}

// treePath is the tree a map path reads and how: "top" or "path". ok is false for any other path.
func treePath(path string) (tree siteTree, how string, ok bool) {
	rest, found := strings.CutPrefix(path, "site.")
	if !found {
		return siteTree{}, "", false
	}
	key, how, found := strings.Cut(rest, ".")
	tree, known := siteTrees[key]
	if !found || !known || (how != "top" && how != "path") {
		return siteTree{}, "", false
	}
	return tree, how, true
}

// RefusedPath is why path may not be in a map, "" if it may: a region's or site group's own slug can belong to two of
// them under different parents (L99).
func RefusedPath(path string) string {
	rest, found := strings.CutPrefix(path, "site.")
	if !found {
		return ""
	}
	key, how, found := strings.Cut(rest, ".")
	if _, known := siteTrees[key]; !known || !found || how != "slug" {
		return ""
	}
	return path + " can't be used: NetBox lets two " + siteTrees[key].many + " have one slug under different parents, " +
		"so a scope for one would give access to both. Use site." + key + ".top for the outermost " + siteTrees[key].one +
		", or site." + key + ".path for the whole path, such as " + exampleOf(key)
}

// exampleOf is a path value for a line to show.
func exampleOf(key string) string {
	if key == "group" {
		return "production/edge/edge-small"
	}
	return "emea/netherlands/amsterdam"
}

// maxTreeDepth bounds how far up a tree the walk goes, so a loop in the data can't hang a sync. NetBox's own trees are a
// few levels deep.
const maxTreeDepth = 32

// ownSite is the id of the site raw is in, "" for none.
func (p Profile) ownSite(raw map[string]any) string {
	return keyOf(asMap(raw["site"]), "id")
}

// node is one region or site group: its slug, its name for a line, and its parent's id, "" for an outermost one.
type node struct{ slug, name, parent string }

func nodesOf(raws []map[string]any, into map[string]node) {
	for _, raw := range raws {
		into[keyOf(raw, "id")] = node{slug: str(raw["slug"]), name: printable(str(raw["name"])), parent: keyOf(asMap(raw["parent"]), "id")}
	}
}

// slugShape is what NetBox lets a slug hold. Nothing else is joined into a path: a slash in one would give two regions one path.
var slugShape = regexp.MustCompile(`^[-A-Za-z0-9_]+$`)

// climbed is a walk up a tree.
type climbed struct {
	// slugs are the slugs from the outermost node down, ids the nodes' ids in the same order.
	slugs, ids []string
	// missing is the id of a node on the way that nodes lacks, looped the id of one met twice or past maxTreeDepth, and
	// bad the id of one whose slug is empty or holds more than a slug does.
	missing, looped, bad string
}

// climb is the walk from id up to the outermost node.
func climb(nodes map[string]node, id string) climbed {
	var up, ids []string
	for been := map[string]bool{}; id != ""; {
		if been[id] || len(up) >= maxTreeDepth {
			return climbed{looped: id}
		}
		been[id] = true
		n, ok := nodes[id]
		switch {
		case !ok:
			return climbed{missing: id}
		case !slugShape.MatchString(n.slug):
			return climbed{bad: id}
		}
		up, ids = append(up, n.slug), append(ids, id)
		id = n.parent
	}
	slices.Reverse(up)
	slices.Reverse(ids)
	return climbed{slugs: up, ids: ids}
}

// valueOf is what a map path gives of a climb: the outermost slug, or all of them as a path.
func valueOf(how string, slugs []string) string {
	if how == "top" {
		return slugs[0]
	}
	return strings.Join(slugs, "/")
}

// siteNodes is the id of the node of tree that each site is in, by site id, "" for none. A site that a device names and the
// list lacks is asked for by its id; if REST doesn't give it, the token can't see it.
func (s *Source) siteNodes(ctx context.Context, p Profile, tree siteTree, raws []map[string]any) (map[string]string, error) {
	list, _, err := s.c.restAll(ctx, restList{path: "/api/dcim/sites/", one: "site", many: "sites"}, s.cfg.PageSize)
	if err != nil {
		return nil, err
	}
	have := make(map[string]map[string]any, len(list))
	for _, site := range list {
		have[keyOf(site, "id")] = site
	}
	var lacking []string
	for _, raw := range raws {
		if id := p.ownSite(raw); id != "" && have[id] == nil && !slices.Contains(lacking, id) {
			lacking = append(lacking, id)
		}
	}
	slices.Sort(lacking)
	for ids := range slices.Chunk(lacking, p.idsPerRequest) {
		_, got, err := s.c.restListAt(ctx, "/api/dcim/sites/", url.Values{"id": ids, "limit": {strconv.Itoa(p.idsPerRequest)}})
		if err != nil {
			return nil, err
		}
		for _, site := range got {
			have[keyOf(site, "id")] = site
		}
	}
	var below []map[string]any
	for _, raw := range raws {
		if id := p.ownSite(raw); id != "" && have[id] == nil {
			below = append(below, raw)
		}
	}
	if len(below) > 0 {
		product := productName(p.Product)
		return nil, fmt.Errorf("the token can't see the site of %s, so port49 can't tell their %s, and this sync changed "+
			"nothing. A device removed from %s also stays in port49 until this is fixed. In %[3]s, give the token's user view "+
			"permission on dcim.site, for every site", devicesText(p, below, len(below)), tree.one, product)
	}
	out := make(map[string]string, len(have))
	for id, site := range have {
		out[id] = keyOf(asMap(site[tree.key]), "id")
	}
	return out, nil
}

// regions is, for each tree path in the map, the value each site gives: path → site id → value. The sites and the trees'
// lists are read over REST, only if the map names a tree path. A node that a site or a node names and the list lacks is
// asked for by its id, since it may have been made after the list was read; if REST doesn't give it, the token can't see
// it, which is the error (L99).
func (s *Source) regions(ctx context.Context, p Profile, api string, raws []map[string]any) (map[string]map[string]string, error) {
	mp := s.cfg.Mapping.mapOf(p)
	var attrs []string
	for _, attr := range sortedKeys(mp) {
		if _, _, ok := treePath(mp[attr]); ok {
			attrs = append(attrs, attr)
		}
	}
	if len(attrs) == 0 {
		return nil, nil
	}
	kept := slices.DeleteFunc(slices.Clone(raws), func(raw map[string]any) bool { return !s.cfg.Mapping.keeps(p, api, raw) })
	out := map[string]map[string]string{}
	trees := map[string]*readTree{}
	for _, attr := range attrs {
		tree, how, _ := treePath(mp[attr])
		t := trees[tree.key]
		if t == nil {
			var err error
			if t, err = s.readTree(ctx, p, tree, kept); err != nil {
				return nil, err
			}
			trees[tree.key] = t
		}
		found := map[string]string{}
		for pass := 0; ; pass++ {
			if pass > maxTreeDepth+2 {
				return nil, fmt.Errorf("the %s tree of %s kept naming %s that REST does not give, so this sync changed nothing. "+
					"Run it again, and if it fails again check the parents of the %s in %s", tree.one, productName(p.Product),
					tree.many, tree.many, productName(p.Product))
			}
			// missing is each node the walk reached and the list doesn't have, with the devices below it.
			missing := map[string][]map[string]any{}
			var none, deep, bad, long []map[string]any
			var badID, longName string
			var longLen int
			for _, raw := range kept {
				site := p.ownSite(raw)
				c := climb(t.nodes, t.of[site])
				switch {
				case site == "" || t.of[site] == "":
					none = append(none, raw)
				case c.looped != "":
					deep = append(deep, raw)
				case c.bad != "":
					bad, badID = append(bad, raw), c.bad
				case c.missing != "":
					missing[c.missing] = append(missing[c.missing], raw)
				default:
					if v := valueOf(how, c.slugs); bundle.TextOK(v) {
						found[site] = v
					} else {
						long = append(long, raw)
						if len(v) > longLen {
							longName, longLen = t.nodes[c.ids[len(c.ids)-1]].name, len(v)
						}
					}
				}
			}
			if len(deep) > 0 {
				return nil, fmt.Errorf("the %s tree of %s loops or is more than %d levels deep, so port49 can't tell the %s "+
					"of %s, and this sync changed nothing. In %s, check the parents of the %s above those devices' sites",
					tree.one, productName(p.Product), maxTreeDepth, tree.one, devicesText(p, deep, len(deep)),
					productName(p.Product), tree.many)
			}
			if len(bad) > 0 {
				return nil, fmt.Errorf("the %s with ID %s (%s) in %s has a slug that is empty or holds more than letters, "+
					"digits, - and _, so port49 can't tell the %s of %s, and this sync changed nothing. A slug with a / would "+
					"give two %s one path. In %[4]s, give it a slug of letters, digits, - and _ only", tree.one, printable(badID),
					strconv.Quote(t.nodes[badID].name), productName(p.Product), tree.one, devicesText(p, bad, len(bad)), tree.many)
			}
			if len(long) > 0 {
				return nil, fmt.Errorf("the path of the %s above %s is up to %d bytes (the longest ends at %s), more than the 255 "+
					"an attribute holds, so port49 can't give them a %s, and this sync changed nothing. In port49-inventory.yaml map "+
					"%s to site.%s.top instead, or shorten the slugs of the %s in %s", tree.one, devicesText(p, long, len(long)),
					longLen, strconv.Quote(longName), tree.one, attr, tree.key, tree.many, productName(p.Product))
			}
			if len(missing) == 0 {
				s.sayWithoutTree(p, attr, tree, none)
				break
			}
			if err := s.askNodes(ctx, p, tree, missing, t.nodes); err != nil {
				return nil, err
			}
		}
		out[mp[attr]] = found
	}
	return out, nil
}

// readTree is one tree as the lists give it: its nodes by id, and the node each site is in.
type readTree struct {
	nodes map[string]node
	of    map[string]string
}

func (s *Source) readTree(ctx context.Context, p Profile, tree siteTree, kept []map[string]any) (*readTree, error) {
	of, err := s.siteNodes(ctx, p, tree, kept)
	if err != nil {
		return nil, err
	}
	list, _, err := s.c.restAll(ctx, restList{path: tree.list, one: tree.one, many: tree.many}, s.cfg.PageSize)
	if err != nil {
		return nil, err
	}
	nodes := make(map[string]node, len(list))
	nodesOf(list, nodes)
	outermost := map[string]string{} // slug → id
	for _, id := range sortedKeys(nodes) {
		if n := nodes[id]; n.parent == "" {
			if other, dup := outermost[n.slug]; dup {
				return nil, fmt.Errorf("two outermost %s of %s have the slug %s (ids %s and %s), so a scope on it would give "+
					"access to both, and this sync changed nothing. In %[2]s, rename or merge one of them",
					tree.many, productName(p.Product), strconv.Quote(printable(n.slug)), printable(other), printable(id))
			}
			outermost[n.slug] = id
		}
	}
	return &readTree{nodes: nodes, of: of}, nil
}

// askNodes adds the nodes in missing to nodes, asked for by their ids: they were made after the list was read. One that
// REST doesn't give is one the token can't see, which is the error.
func (s *Source) askNodes(ctx context.Context, p Profile, tree siteTree, missing map[string][]map[string]any, nodes map[string]node) error {
	for ids := range slices.Chunk(sortedKeys(missing), p.idsPerRequest) {
		_, got, err := s.c.restListAt(ctx, tree.list, url.Values{"id": ids, "limit": {strconv.Itoa(p.idsPerRequest)}})
		if err != nil {
			return err
		}
		nodesOf(got, nodes)
		var below []map[string]any
		for _, id := range ids {
			if _, ok := nodes[id]; !ok {
				below = append(below, missing[id]...)
			}
		}
		if len(below) > 0 {
			product := productName(p.Product)
			return fmt.Errorf("the token can't see a %s above %s, so port49 can't tell the %s there, and this sync changed "+
				"nothing. A device removed from %s also stays in port49 until this is fixed. In %[4]s, give the token's user "+
				"view permission on %s, for every %s", tree.one, devicesText(p, below, len(below)), tree.one, product,
				tree.permission, tree.one)
		}
	}
	return nil
}

// sayWithoutTree says how many devices have no region or site group above their site, when they are others than when
// last said.
func (s *Source) sayWithoutTree(p Profile, attr string, tree siteTree, devs []map[string]any) {
	key := s.withoutChanged(attr, devs)
	if len(devs) == 0 {
		return
	}
	have, them, its := "have", "them", "their"
	if len(devs) == 1 {
		have, them, its = "has", "it", "its"
	}
	s.noteAs(key, fmt.Sprintf("%s %s no %s above %s site, so %s is not set there, and a policy scope's on_missing decides "+
		"about %s", devicesText(p, devs, len(devs)), have, tree.one, its, attr, them))
}
