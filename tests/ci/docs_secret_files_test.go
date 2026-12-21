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
	// a tab's header line, with its indent and its name
	tabHeader = regexp.MustCompile(`^( *)=== "([^"]+)"`)
	// what a command on another host, or in a container of compose's setup, writes isn't in this repository
	elsewhere = regexp.MustCompile(`(?:ssh \S+|setup -c) '[^']*'`)
	// <client-key.pem> stands for the reader's own path
	ownPath = regexp.MustCompile(`<[\w.-]+>`)
	// A key's directory, a Secret's file, a command's output file, the target of a redirect, of install from stdin or of a
	// container's mount. It doesn't know every command: curl -o, ssh-keygen -f, dd of= and $(pwd) are some that no page uses.
	secretPath = regexp.MustCompile(`(?:port49d key .*?--dir[ =]|--from-file=(?:[\w.-]+=)?|create secret tls .*?--key=|\s-?-(?:out|keyout)[ =]|` +
		`(?:^|[^0-9&<>])>>?\s*|/dev/stdin |compose cp \S+ )("?[~$\w./-]+)|-v "?\$PWD/([\w./-]+)`)
	// a copy goes to its last argument
	copied      = regexp.MustCompile(`(?:^|[|;&]|sudo)\s*(?:cp|mv|scp|tee)\s[^|;&<>]*?("?[~$\w./:-]+"?)\s*(?:$|[|;&<>])`)
	secretName  = regexp.MustCompile(`(?i)key|secret|pass|token|signing|credential|\.pem|\.p12|\.keytab|\.tar`)
	notInTheGit = regexp.MustCompile(`^"?(?:/|~/|\$HOME/|-$)`)
	// pages whose commands for containers run in deploy/compose, where git ignores local/
	composePage = regexp.MustCompile(`deploy/compose/README\.md$|operate/(?:containers/\w+|first-sync|inventory-keys)\.md$`)
)

// composeTab is the name of the tab whose commands run in deploy/compose.
const composeTab = "Containers"

// tabAt is the name of the innermost tab that holds the line starting at offset, and "" outside every tab. A tab
// holds the lines after its header that are indented deeper than the header; a line at the header's indent or
// less ends it.
func tabAt(page string, offset int) string {
	type tab struct {
		indent int
		name   string
	}
	var open []tab
	for _, line := range strings.Split(page[:offset], "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		for len(open) > 0 && indent <= open[len(open)-1].indent {
			open = open[:len(open)-1]
		}
		if m := tabHeader.FindStringSubmatch(line); m != nil {
			open = append(open, tab{len(m[1]), m[2]})
		}
	}
	if len(open) == 0 {
		return ""
	}
	// the fence itself must sit inside the tab
	fence := page[strings.LastIndex(page[:offset], "\n")+1 : offset]
	if len(fence)-len(strings.TrimLeft(fence, " ")) <= open[len(open)-1].indent {
		return ""
	}
	return open[len(open)-1].name
}

// secretsInTheRepository are the files with a secret that the shell commands of a page write into, or read from, the directory
// that they run in. That is the repository for most pages, and `git add .` would take such a file.
//
// On a compose page the commands run in deploy/compose, where git ignores local/. If the page has a Containers tab,
// that holds for its Containers tabs alone: the commands of another tab, or of no tab, run where the reader stands.
func secretsInTheRepository(page string, compose bool) []string {
	var out []string
	tabs := strings.Contains(page, `=== "`+composeTab+`"`)
	for _, at := range shellBlock.FindAllStringSubmatchIndex(page, -1) {
		compose := compose && (!tabs || tabAt(page, at[0]) == composeTab)
		commands := strings.ReplaceAll(page[at[2]:at[3]], "\\\n", " ")
		commands = ownPath.ReplaceAllString(elsewhere.ReplaceAllString(commands, ""), "/path")
		for _, line := range strings.Split(commands, "\n") {
			for _, m := range append(secretPath.FindAllStringSubmatch(line, -1), copied.FindAllStringSubmatch(line, -1)...) {
				path := m[1]
				if len(m) > 2 {
					path += m[2]
				}
				if compose && strings.HasPrefix(path, "local/") {
					continue
				}
				secret := strings.Contains(m[0], "--dir") || strings.HasPrefix(m[0], "-v") || strings.Contains(line, " create secret ")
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
		for _, f := range secretsInTheRepository(string(raw), composePage.MatchString(p)) {
			t.Errorf("%s has people keep a secret in %s, where `git add .` finds it: use ~/port49-secrets", p, f)
		}
	}

	for _, bad := range []string{
		"port49d key device core_v1 --dir . --device-owner me",
		"kubectl create secret generic x \\\n  --from-file=core_v1=./core_v1",
		"head -c 32 /dev/urandom | base64 > repository-password",
		"install -m 0600 /dev/stdin source-token",
		`docker run -v "$PWD/secrets:/s" x`,
		"port49d key inventory --dir=signing",
		"kubectl create secret tls x --cert=/a --key=tls.key",
		"openssl ecparam -genkey -noout -out idp-ca.key",
		"openssl req -x509 -keyout ca.key",
		"port49 workload token --out tokens.tsv leaf1",
		"sudo cp /etc/port49/secrets/encryption.key .",
		"printf x | tee source-token >/dev/null",
		"scp host:/etc/port49/secrets/encryption.key keys/",
	} {
		if len(secretsInTheRepository("```sh\n"+bad+"\n```", true)) == 0 {
			t.Errorf("the check misses %q", bad)
		}
	}
	// tabs that are not about the deployment, as in deploy/compose/README.md, leave the whole page in deploy/compose
	if got := secretsInTheRepository("=== \"OIDC\"\n\n    ```sh\n    x > local/a.key\n    ```\n", true); len(got) != 0 {
		t.Errorf("a compose page with no Containers tab: the check finds %q, want nothing", got)
	}
	if len(secretsInTheRepository("```sh\nx > local/a.key\n```", false)) != 1 || len(secretsInTheRepository("```sh\nx > local/a.key\n```", true)) != 0 {
		t.Error("local/ is ignored in deploy/compose only")
	}

	// On a page with tabs, only the Containers tab runs in deploy/compose.
	tabbed := "1. Save the key.\n\n" +
		"    === \"systemd\"\n\n        ```sh\n        x > local/systemd.key\n        ```\n\n" +
		"    === \"Containers\"\n\n        Text.\n\n        ```sh\n        x > local/containers.key\n        ```\n\n" +
		"    === \"Helm\"\n\n        ```sh\n        x > local/helm.key\n        ```\n\n" +
		"2. The next step, outside every tab:\n\n    ```sh\n    x > local/outside.key\n    ```\n"
	got := strings.Join(secretsInTheRepository(tabbed, true), " ")
	if want := "local/systemd.key local/helm.key local/outside.key"; got != want {
		t.Errorf("on a compose page with tabs the check finds %q, want %q: local/ is ignored only where the "+
			"Containers tab's commands run", got, want)
	}
}
