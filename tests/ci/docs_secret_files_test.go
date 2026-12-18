package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	shellBlock = regexp.MustCompile("(?s)```sh\n(.*?)```")
	// what a command on another host, or in a container of compose's setup, writes isn't in this repository
	elsewhere = regexp.MustCompile(`(?:ssh \S+|setup -c) '[^']*'`)
	// <client-key.pem> stands for the reader's own path
	ownPath = regexp.MustCompile(`<[\w.-]+>`)
	// a key's directory, a Secret's file, or the target of a redirect, of install from stdin or of a container's mount
	secretPath  = regexp.MustCompile(`(?:port49d key .*?--dir |--from-file=(?:[\w.-]+=)?|(?:^|[^0-9&<>])>>?\s*|/dev/stdin |compose cp \S+ )("?[~$\w./-]+)|-v "?\$PWD/([\w./-]+)`)
	secretName  = regexp.MustCompile(`(?i)key|secret|pass|token|signing|credential|\.pem|\.p12|\.keytab|\.tar`)
	notInTheGit = regexp.MustCompile(`^"?(?:/|~/|\$HOME/|local/|-$)`)
)

// secretsInTheRepository are the files with a secret that the shell commands of a page write into, or read from, the directory
// that they run in. That is the repository for most pages, and `git add .` would take such a file.
func secretsInTheRepository(page string) []string {
	var out []string
	for _, block := range shellBlock.FindAllStringSubmatch(page, -1) {
		commands := strings.ReplaceAll(block[1], "\\\n", " ")
		commands = ownPath.ReplaceAllString(elsewhere.ReplaceAllString(commands, ""), "/path")
		for _, line := range strings.Split(commands, "\n") {
			for _, m := range secretPath.FindAllStringSubmatch(line, -1) {
				path := m[1] + m[2]
				secret := strings.Contains(m[0], "--dir ") || m[2] != "" || strings.Contains(line, " create secret ")
				if (secret || secretName.MatchString(m[0])) && !notInTheGit.MatchString(path) {
					out = append(out, path)
				}
			}
		}
	}
	return out
}

// The docs tell people to make keys, tokens and passwords outside the repository, or in deploy/compose/local, which git ignores.
func TestTheDocsKeepSecretsOutOfTheRepository(t *testing.T) {
	pages := []string{"../../README.md"}
	for _, root := range []string{"../../docs/site", "../../deploy", "../../clients", "../../examples"} {
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".md") {
				pages = append(pages, p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range pages {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range secretsInTheRepository(string(raw)) {
			t.Errorf("%s has people keep a secret in %s, where `git add .` finds it: use ~/port49-secrets", p, f)
		}
	}

	for _, bad := range []string{
		"port49d key device core_v1 --dir . --device-owner me",
		"kubectl create secret generic x \\\n  --from-file=core_v1=./core_v1",
		"head -c 32 /dev/urandom | base64 > repository-password",
		"install -m 0600 /dev/stdin netbox-token",
		`docker run -v "$PWD/secrets:/s" x`,
	} {
		if len(secretsInTheRepository("```sh\n"+bad+"\n```")) != 1 {
			t.Errorf("the check misses %q", bad)
		}
	}
}
