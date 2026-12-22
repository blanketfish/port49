package ci

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/docgen"
)

// Every platform has a task page and a details page. A reader who moves from one platform to another must find
// the same sections in the same order, and the task page must stay free of lab notes, which belong on the
// details page.

var devicePageSections = []string{
	"Before you start",
	"Load the configuration",
	"Paste it, step by step",
	"Check that it works",
	"Locked out partway",
	"Turn it off again",
	"What we haven't tested",
}

var h2Line = regexp.MustCompile(`(?m)^## (.+?)(?:\s*\{#[^}]+\})?\s*$`)

// h2sOutsideFences is the level-two headings of a page, leaving out any inside a code fence.
func h2sOutsideFences(text string) []string {
	var out []string
	fence := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fence = !fence
			continue
		}
		if fence {
			continue
		}
		if m := h2Line.FindStringSubmatch(l); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

func TestTheDevicePagesHaveTheSameSectionsInTheSameOrder(t *testing.T) {
	for _, p := range docgen.DevicePages {
		if len(p.Suffixes) == 0 {
			continue // other-platforms is a page about no platform
		}
		page := filepath.Join(docsRoot, "install", "device", p.Slug+".md")
		got := h2sOutsideFences(readFile(t, page))
		if strings.Join(got, "|") != strings.Join(devicePageSections, "|") {
			t.Errorf("%s: the sections are\n  %s\nevery platform page has these, in this order, so a reader who moves "+
				"between platforms finds each thing in the same place:\n  %s\nIf a section does not apply to this "+
				"platform, keep its heading and say so in one sentence.",
				page, strings.Join(got, "\n  "), strings.Join(devicePageSections, "\n  "))
		}
	}
}

func TestTheDeviceTaskPagesLinkNoLabNotes(t *testing.T) {
	for _, p := range docgen.DevicePages {
		if len(p.Suffixes) == 0 {
			continue
		}
		page := filepath.Join(docsRoot, "install", "device", p.Slug+".md")
		text := readFile(t, page)
		if strings.Contains(text, "tests/lab/results") || strings.Contains(text, "reference/lab-register.md") {
			t.Errorf("%s links a lab note or a register entry. The task page says what to do. Move the evidence to "+
				"reference/platforms/%s.md, which has the lab notes and the evidence table.", page, p.Slug)
		}
		if !strings.Contains(text, "reference/platforms/"+p.Slug+".md") {
			t.Errorf("%s does not link its details page reference/platforms/%s.md", page, p.Slug)
		}
	}
}
