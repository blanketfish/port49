package sdtest

import (
	"path/filepath"
	"sort"
	"strings"
)

// KeptFiles is the output, by path, of the removal cell's listing: path, type, owner and mode, or path#content
// and a checksum. Some values are checksums of keys: never print one. A service saves its state through a .tmp-
// file that it renames at once, so one that the list caught is nothing an admin has.
func KeptFiles(out string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		path, rest, _ := strings.Cut(l, " ")
		if strings.HasPrefix(path, "/var/lib/") && strings.HasPrefix(filepath.Base(path), ".tmp-") {
			continue
		}
		m[path] = rest
	}
	return m
}

// KeptProblems names the paths the removal took, changed or added. A new file in a service's state
// directory is no problem: the service may write one as it stops.
func KeptProblems(before, after map[string]string) []string {
	var p []string
	for path, was := range before {
		now, ok := after[path]
		switch name, content := strings.CutSuffix(path, "#content"); {
		case !ok && !content:
			p = append(p, name+" is gone")
		case ok && now != was && content:
			p = append(p, name+" has other content")
		case ok && now != was:
			p = append(p, name+" has another type, owner or mode")
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok && !strings.HasSuffix(path, "#content") && !strings.HasPrefix(path, "/var/lib/") {
			p = append(p, path+" is new")
		}
	}
	sort.Strings(p)
	return p
}
