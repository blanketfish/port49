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
	// A key's directory, a Secret's file, a command's output file, the target of a redirect, of install from stdin or of a
	// container's mount. It doesn't know every command: curl -o, ssh-keygen -f, dd of= and $(pwd) are some that no page uses.
	secretPath = regexp.MustCompile(`(?:port49d key .*?--dir[ =]|--from-file=(?:[\w.-]+=)?|create secret tls .*?--key=|\s-?-(?:out|keyout)[ =]|` +
		`(?:^|[^0-9&<>])>>?\s*|/dev/stdin |compose cp \S+ )("?[~$\w./-]+)|-v "?\$PWD/([\w./-]+)`)
	// a copy goes to its last argument
	copied      = regexp.MustCompile(`(?:^|[|;&]|sudo)\s*(?:cp|mv|scp|tee)\s[^|;&<>]*?("?[~$\w./:-]+"?)\s*(?:$|[|;&<>])`)
	secretName  = regexp.MustCompile(`(?i)key|secret|pass|token|signing|credential|\.pem|\.p12|\.keytab|\.tar`)
	notInTheGit = regexp.MustCompile(`^"?(?:/|~/|\$HOME/|-$)`)
	// pages whose commands for containers run in deploy/compose, where git ignores local/
	composePage = regexp.MustCompile(`deploy/compose/README\.md$|operate/(?:containers/\w+|first-sync|inventory-keys)\.md$|admin/key-rotation\.md$`)
)

// secretsInTheRepository are the files with a secret that the shell commands of a page write into, or read from, the directory
// that they run in. That is the repository for most pages, and `git add .` would take such a file.
func secretsInTheRepository(page string, compose bool) []string {
	var out []string
	for _, block := range shellBlock.FindAllStringSubmatch(page, -1) {
		commands := strings.ReplaceAll(block[1], "\\\n", " ")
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
	if len(secretsInTheRepository("```sh\nx > local/a.key\n```", false)) != 1 || len(secretsInTheRepository("```sh\nx > local/a.key\n```", true)) != 0 {
		t.Error("local/ is ignored in deploy/compose only")
	}
}
