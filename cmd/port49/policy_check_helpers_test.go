package main

// Shared by the tests of what `policy test` and `policy diff` say about characters.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const polBase = `platform_set: 1.4.0
keys:
  prod_key: {current: {version: 1, secret_ref: "file:/etc/port49/keys/prod-v1"}}
key_groups:
  - {match: {cidr: 10.0.0.0/8}, key_ref: prod_key}
scopes:
  - {name: all_devices, match: {}}
  - {name: core, match: {site: core}, on_missing: exclude}
  - {name: core_guard, match: {site: core}, on_missing: include, attached_roles: {humans: [no_config]}}
roles:
  - {name: admin, privilege: admin, permit: ["**"]}
  - {name: read_only, privilege: readonly, permit: ["show **"]}
  - {name: no_config, deny: ["configure **"]}
subjects:
  - {name: seniors, principal: ["user:senior@example.com"], username: senior, token_ttl: 60s, api: [revoke_others]}
  - {name: juniors, principal: ["user:junior@example.com"], username: junior, token_ttl: 60s, api: [revoke_others]}
grants:
  - {subject: seniors, scope: core, roles: [admin]}
  - {subject: juniors, scope: all_devices, roles: [read_only]}
tests:
  - {subject: seniors, device: core-01, command: "show version", expect: permit}
`

const polInv = `devices:
  - {name: core-01, platform: arista_eos, addresses: [10.0.0.1], attributes: {site: core}}
  - {name: lab-01, platform: arista_eos, addresses: [10.0.1.1], attributes: {site: lab}}
`

func polRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errs lockedBuffer
	code := run(args, &out, &errs)
	return code, out.String() + errs.String()
}

func polFile(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func polEdit(t *testing.T, pairs ...string) string {
	t.Helper()
	body := polBase
	for i := 0; i < len(pairs); i += 2 {
		next := strings.Replace(body, pairs[i], pairs[i+1], 1)
		if next == body {
			t.Fatalf("%q isn't in the file", pairs[i])
		}
		body = next
	}
	return body
}

func polASCII(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x7f && r >= ' ' {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strings.ToLower(strings.TrimPrefix(quoteRune(r), "'")), "'"))
		}
	}
	return b.String()
}

func quoteRune(r rune) string { return strconv.QuoteRuneToASCII(r) }
