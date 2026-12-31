// Command docsfill writes the release into the pages before the site is built, so a reader can copy a command and follow a link as
// they are. It changes the files in the checkout, so only the docs workflow runs it. Run from the repository root with the tags
// fetched. For a final release tag it writes
//
//   - the version in place of <version>, and after PORT49_VERSION, in the pages for people
//   - blob/vX.Y.Z in place of blob/main in links to the repository, and the same for raw files
//
// For every other ref it writes the version of the newest release, and leaves the links on main. Before the first release it
// changes nothing.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	releaseTag = regexp.MustCompile(`^refs/tags/v([0-9]+\.[0-9]+\.[0-9]+)$`)
	finalTag   = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	pinned     = regexp.MustCompile(`(PORT49_VERSION(?:=|: *)"?)[0-9]+\.[0-9]+\.[0-9]+`)
	repository = regexp.MustCompile(`(https://github\.com/blanketfish/port49/(?:blob|tree)|https://raw\.githubusercontent\.com/blanketfish/port49)/main/`)
)

// fill is text with version in it, and with links to the files of that release if release is true. commands is whether <version> is
// port49's: in the reference and the agents' pages it can be another program's.
func fill(text, version string, release, commands bool) string {
	if commands {
		text = strings.ReplaceAll(text, "<version>", version)
		text = pinned.ReplaceAllString(text, "${1}"+version)
	}
	if release {
		text = repository.ReplaceAllString(text, "${1}/v"+version+"/")
	}
	return text
}

// versionFor is the version for ref, and whether ref is that release itself. It is empty before the first release.
func versionFor(ref string, tags []string) (version string, release bool) {
	if m := releaseTag.FindStringSubmatch(ref); m != nil {
		return m[1], true
	}
	for _, t := range tags { // newest first
		if finalTag.MatchString(t) {
			return strings.TrimPrefix(t, "v"), false
		}
	}
	return "", false
}

// included is a page's line that takes in another Markdown file of the repository, or a part of one.
var included = regexp.MustCompile(`(?m)^ *--8<-- "([^":]+\.md)(?::[^"]*)?"`)

// pages are the files the site is built from: every page, and every Markdown file outside docs/site that a page includes.
func pages(root string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	site := filepath.Join(root, "docs", "site")
	err := filepath.WalkDir(site, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		out = append(out, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range included.FindAllStringSubmatch(string(b), -1) {
			f := filepath.Join(root, filepath.FromSlash(m[1]))
			if inSite, _ := filepath.Rel(site, f); seen[f] || !strings.HasPrefix(inSite, "..") {
				continue
			}
			seen[f] = true
			out = append(out, f)
		}
		return nil
	})
	return out, err
}

func run(root, ref string) (string, error) {
	cmd := exec.Command("git", "tag", "-l", "v*", "--sort=-v:refname")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git tag: %w", err)
	}
	version, release := versionFor(ref, strings.Fields(string(out)))
	if version == "" {
		return "", nil
	}
	files, err := pages(root)
	if err != nil {
		return "", err
	}
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		commands := !strings.HasPrefix(rel, "docs/site/agents/") && !strings.HasPrefix(rel, "docs/site/reference/")
		if text := fill(string(b), version, release, commands); text != string(b) {
			if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
				return "", err
			}
		}
	}
	return version, nil
}

func main() {
	ref := flag.String("ref", "", "the ref the site is built for, as in $GITHUB_REF")
	flag.Parse()
	version, err := run(".", *ref)
	if err != nil {
		fmt.Fprintln(os.Stderr, "docsfill:", err)
		os.Exit(1)
	}
	fmt.Println("filled=" + version)
}
