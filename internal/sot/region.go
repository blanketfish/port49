package sot

import "strings"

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
