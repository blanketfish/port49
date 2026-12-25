package ci

// Task 23: the contributor docs. They are files of the repository, not pages of the site, so their paths climb out
// of docs/site. Each string is a fact a contributor needs.
func init() {
	mustSay["../../CONTRIBUTING.md"] = append(mustSay["../../CONTRIBUTING.md"],
		"make hooks", "make test && make vet", "closed — measured", "A results note wins over a doc",
	)
	mustSay["../qualification.md"] = append(mustSay["../qualification.md"],
		"make qual-vet", "engine_gaps", "-only=", "never hosted", "tests/lab/README.md",
	)
	mustSay["../../RELEASING.md"] = append(mustSay["../../RELEASING.md"],
		"Only a maintainer cuts a release",
	)
}
