package ci

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	shellBlock = regexp.MustCompile("(?s)```sh(?: title=\"[^\"]*\")?\n(.*?)```")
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
	copied     = regexp.MustCompile(`(?:^|[|;&]|sudo)\s*(?:cp|mv|scp|tee)\s[^|;&<>]*?("?[~$\w./:-]+"?)\s*(?:$|[|;&<>])`)
	secretName = regexp.MustCompile(`(?i)key|secret|pass|token|signing|credential|\.pem|\.p12|\.keytab|\.tar`)
	// the reader's copy of an ExternalSecret example says where each secret is kept and holds none, so it may lie beside values.yaml
	storeRefs   = regexp.MustCompile(`deploy/helm/port49/examples/external-secret(?:-install|-inventory)?\.yaml`)
	notInTheGit = regexp.MustCompile(`^"?(?:/|~/|\$HOME/|-$)`)
	// pages whose commands for containers run in deploy/compose, where git ignores local/
	composePage = regexp.MustCompile(`deploy/compose/README\.md$|(?:install/(?:containers|devices/netbox-nautobot|start-a-sync)|operate/servers/upgrade/containers|troubleshoot/(?:wont-start-containers|inventory-key(?:-[a-z-]+)?)|operate/keys/(?:index|device-key)|operate/devices/(?:start-a-sync|change-source))\.md$`)
)

// composeTab is the name of the tab whose commands run in deploy/compose.
const composeTab = "Containers"

// deploymentTabs are the tabs a page has one of for each way to run port49. A page with any of them is a page
// with tabs, also when it leaves the Containers tab out.
var deploymentTabs = []string{"systemd", composeTab, "Helm"}

// inTab says whether the line starting at offset is in a tab called name, directly or in a tab nested in it. A
// tab holds the lines after its header that are indented deeper than the header; a line at the header's indent
// or less ends it, and so does a code fence there.
func inTab(page string, offset int, name string) bool {
	type tab struct {
		indent int
		name   string
	}
	var open []tab
	closeTo := func(indent int) {
		for len(open) > 0 && indent <= open[len(open)-1].indent {
			open = open[:len(open)-1]
		}
	}
	lines := strings.Split(page[:offset], "\n")
	for _, line := range lines[:len(lines)-1] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		closeTo(len(line) - len(strings.TrimLeft(line, " ")))
		if m := tabHeader.FindStringSubmatch(line); m != nil {
			open = append(open, tab{len(m[1]), m[2]})
		}
	}
	// the last piece is the indent before the fence at offset
	closeTo(len(lines[len(lines)-1]))
	for _, t := range open {
		if t.name == name {
			return true
		}
	}
	return false
}

// secretsInTheRepository are the files with a secret that the shell commands of a page write into, or read from, the directory
// that they run in. That is the repository for most pages, and `git add .` would take such a file.
//
// On a compose page the commands run in deploy/compose, where git ignores local/. If the page has a tab for a way to
// run port49, that holds for its Containers tabs alone: the commands of another tab, or of no tab, run where the
// reader stands.
func secretsInTheRepository(page string, compose bool) []string {
	var out []string
	tabs := false
	for _, name := range deploymentTabs {
		tabs = tabs || strings.Contains(page, `=== "`+name+`"`)
	}
	for _, at := range shellBlock.FindAllStringSubmatchIndex(page, -1) {
		compose := compose && (!tabs || inTab(page, at[0], composeTab))
		commands := strings.ReplaceAll(page[at[2]:at[3]], "\\\n", " ")
		commands = storeRefs.ReplaceAllString(commands, "example.yaml")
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
		"cp deploy/helm/port49/examples/external-secret.yaml ~/port49-secrets/encryption.key .",
	} {
		if len(secretsInTheRepository("```sh\n"+bad+"\n```", true)) == 0 {
			t.Errorf("the check misses %q", bad)
		}
		// a titled block is read as well as a plain one
		if len(secretsInTheRepository("```sh title=\"On the port49d server\"\n"+bad+"\n```", true)) == 0 {
			t.Errorf("the check misses %q in a block with a title", bad)
		}
	}
	if got := secretsInTheRepository("```sh\ncp deploy/helm/port49/examples/external-secret.yaml deploy/helm/port49/examples/external-secret-install.yaml .\n```", false); len(got) != 0 {
		t.Errorf("the ExternalSecret examples hold no secret: the check finds %q, want nothing", got)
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

	// A page with deployment tabs and no Containers tab is still a page with tabs: nothing on it runs in deploy/compose.
	noContainers := "<!-- no-tab: containers, because the stack ships no such job -->\n\n" +
		"=== \"systemd\"\n\n    ```sh\n    x > local/systemd.key\n    ```\n\n" +
		"=== \"Helm\"\n\n    ```sh\n    x > local/helm.key\n    ```\n"
	got = strings.Join(secretsInTheRepository(noContainers, true), " ")
	if want := "local/systemd.key local/helm.key"; got != want {
		t.Errorf("on a compose page with systemd and Helm tabs and no Containers tab the check finds %q, want %q", got, want)
	}

	// A tab inside the Containers tab is still in deploy/compose, and so is what follows it in the Containers tab.
	nested := "=== \"systemd\"\n\n    ```sh\n    x > local/systemd.key\n    ```\n\n" +
		"=== \"Containers\"\n\n" +
		"    === \"OIDC\"\n\n        ```sh\n        x > local/inner.key\n        ```\n\n" +
		"    ```sh\n    x > local/after.key\n    ```\n\n" +
		"=== \"Helm\"\n\n    ```sh\n    x > local/helm.key\n    ```\n"
	got = strings.Join(secretsInTheRepository(nested, true), " ")
	if want := "local/systemd.key local/helm.key"; got != want {
		t.Errorf("with a tab nested in the Containers tab the check finds %q, want %q", got, want)
	}
}
