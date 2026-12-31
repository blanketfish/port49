package policy

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/blanketfish/port49/internal/platform"
)

// A permit the device refuses in its own parser at the session's level is
// dead: the device never asks port49 about it (spec §12, "Intersection
// checks"). On EOS and IOS-XE at readonly `clear counters` is refused; on
// IOS-XE at operator it is the one command level 7 runs, and `configure
// terminal` is still refused (tests/lab/results/ceiling-*.md). NX-OS refuses
// nothing, so nothing is dead there.
func TestADeadRuleIsReported(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: noc, privilege: readonly, permit: [show **, clear counters]}
  - {name: ops, privilege: operator, permit: [show **, clear counters, configure terminal]}
subjects:
  - {name: a, principal: "user:a@example.com", username: a, token_ttl: 60s}
  - {name: b, principal: "user:b@example.com", username: b, token_ttl: 60s}
grants:
  - {subject: a, scope: all_devices, roles: [noc]}
  - {subject: b, scope: all_devices, roles: [ops]}
`)
	got := findings(p, FindingDeadRule)
	want := []string{
		`role "noc": permit "clear counters" cannot be reached at readonly (priv-lvl=1) on cisco_iosxe`,
		`role "noc": permit "clear counters" cannot be reached at readonly (priv-lvl=1, roles=network-operator) on arista_eos`,
		`role "ops": permit "configure terminal" cannot be reached at operator (priv-lvl=7) on cisco_iosxe`,
	}
	if len(got) != len(want) {
		t.Fatalf("%d findings, want %d: %q", len(got), len(want), got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("finding %d: %q, want %q…", i, got[i], want[i])
		}
	}
	if !strings.Contains(got[2], "tests/lab/results/ceiling-cisco_iosxe.md") {
		t.Errorf("the finding cites the note: %q", got[2])
	}
}

// A subject port49 confines at a level whose device role, on its own, is
// every command is exposed when the device falls back to local (spec §6,
// §12): it is named with what port49 permits it and what the fallback gives.
// A subject port49 permits everything is not, and neither is a level the
// fallback does not widen.
func TestAFallbackExposureIsReported(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: backup, privilege: admin, permit: [show **]}
  - {name: root, privilege: admin, permit: ["**"]}
  - {name: noc, privilege: readonly, permit: [show **]}
subjects:
  - {name: svc_oxidized, principal: "app:oxidized", username: oxidized, token_ttl: 60s}
  - {name: admins, principal: "user:a@example.com", username: a, token_ttl: 60s}
  - {name: noc, principal: "user:n@example.com", username: n, token_ttl: 60s}
grants:
  - {subject: svc_oxidized, scope: all_devices, roles: [backup]}
  - {subject: admins, scope: all_devices, roles: [root]}
  - {subject: noc, scope: all_devices, roles: [noc]}
`)
	got := findings(p, FindingFallbackExposure)
	// IOS-XE has no fallback entry: with port49d down, a token session there
	// was refused every command (tests/lab/results/L22-cisco_iosxe.md).
	if len(got) != 2 {
		t.Fatalf("one per platform with a fallback, for svc_oxidized alone: %q", got)
	}
	for i, platformName := range []string{"arista_eos", "cisco_nxos"} {
		if !strings.HasPrefix(got[i], `subject "svc_oxidized" at admin (`) || !strings.Contains(got[i], ") on "+platformName+
			": port49's rules confine it to show **, and if port49 cannot answer") {
			t.Errorf("%q", got[i])
		}
	}
	if !strings.Contains(got[0], "it gets network-admin, of the commands measured: clear counters ran, clear ip bgp * passed authorization (BGP inactive on the lab node), configuration changed") {
		t.Errorf("%q", got[0])
	}
}

// The exposure lists the composition's permits unquoted, where the printer's
// quote redaction cannot reach them, so it redacts them itself: a permit with
// a value redaction hides reads «redacted» (spec §5.8).
func TestAFallbackExposureRedactsThePermits(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: snmp, privilege: admin, permit: [show **, snmp-server community public **]}
subjects:
  - {name: svc, principal: "app:svc", username: svc, token_ttl: 60s}
grants:
  - {subject: svc, scope: all_devices, roles: [snmp]}
`)
	got := findings(p, FindingFallbackExposure)
	if len(got) == 0 {
		t.Fatal("no exposure reported")
	}
	for _, f := range got {
		if strings.Contains(f, "public") || !strings.Contains(f, "snmp-server community «redacted» **") {
			t.Errorf("%q", f)
		}
	}
}

// intersectBody is a readonly role with a dead permit on EOS and a confined
// admin subject, for the block tests below.
const intersectBody = `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: noc, privilege: readonly, permit: [show **, clear counters]}
  - {name: backup, privilege: admin, permit: [show **]}
subjects:
  - {name: a, principal: "user:a@example.com", username: a, token_ttl: 60s}
  - {name: svc, principal: "app:svc", username: svc, token_ttl: 60s}
grants:
  - {subject: a, scope: all_devices, roles: [noc]}
  - {subject: svc, scope: all_devices, roles: [backup]}
`

// printed is each finding as `port49 policy test` and port49d print it,
// through the redaction of quoted values.
func printed(p *Policy, kind string) []string {
	var out []string
	for _, f := range findings(p, kind) {
		out = append(out, platform.RedactQuoted(p.Redactions(), f))
	}
	return out
}

func onPlatform(list []string, name string) []string {
	var out []string
	for _, f := range list {
		if strings.Contains(f, " on "+name+":") {
			out = append(out, f)
		}
	}
	return out
}

// A block adds to what the set measured and never takes it away (spec §8,
// §12): its unreachable rules join the set's for the level, and its fallback
// text follows the set's as the operator's note. `replace: true` keeps both
// too: the device behind the name is the same device.
func TestABlockCannotWeakenTheIntersectionReports(t *testing.T) {
	for name, block := range map[string]string{
		"a shorter list and new text": `platforms:
  arista_eos:
    unreachable: {readonly: [show users detail **]}
    fallback: {admin: "read-only in practice"}
`,
		"replace": `platforms:
  arista_eos: {replace: true, privilege_attributes: [priv-lvl, roles], role_order: {roles: [network-operator, network-admin]},
    privilege: {readonly: [priv-lvl=1, roles=network-operator], operator: [priv-lvl=15, roles=network-operator],
      admin: [priv-lvl=15, roles=network-admin]}}
`,
	} {
		p := mustParse(t, block+intersectBody)
		if dead := onPlatform(findings(p, FindingDeadRule), "arista_eos"); len(dead) != 1 ||
			!strings.HasPrefix(dead[0], `role "noc": permit "clear counters" cannot be reached`) {
			t.Errorf("%s: the set's dead rule: %q", name, dead)
		}
		exposed := onPlatform(findings(p, FindingFallbackExposure), "arista_eos")
		if len(exposed) != 1 || !strings.Contains(exposed[0], "it gets network-admin, of the commands measured: clear counters ran, clear ip bgp * passed authorization (BGP inactive on the lab node), configuration changed") {
			t.Errorf("%s: the set's fallback: %q", name, exposed)
		}
		if name != "replace" && !strings.Contains(exposed[0], `changed (operator note: "read-only in practice"): more`) {
			t.Errorf("%s: the block's note: %q", name, exposed[0])
		}
	}
}

// The fallback text, the operator's note included, and the dead rule's
// unreachable list are printed unquoted, so they are redacted where the
// report is built (spec §5.8).
func TestTheIntersectionReportsRedactBlockText(t *testing.T) {
	p := mustParse(t, `platforms:
  arista_eos:
    unreachable: {readonly: [snmp-server community public **]}
    fallback: {admin: "snmp-server community Hunter2 ro"}
`+strings.Replace(intersectBody, "clear counters]", "clear counters, snmp-server community public **]", 1))
	dead := onPlatform(printed(p, FindingDeadRule), "arista_eos")
	if len(dead) != 2 {
		t.Fatalf("%q", dead)
	}
	// The block's rule is the operator's, listed apart from the set's.
	for _, f := range dead {
		if strings.Contains(f, "public") || strings.Contains(f, `"snmp-server community`) &&
			!strings.Contains(f, "(operator-listed unreachable, not measured: snmp-server community «redacted» **)") {
			t.Errorf("%q", f)
		}
	}
	exposed := onPlatform(printed(p, FindingFallbackExposure), "arista_eos")
	if len(exposed) != 1 || strings.Contains(exposed[0], "Hunter2") ||
		!strings.Contains(exposed[0], `(operator note: "snmp-server community «redacted» «redacted»")`) {
		t.Errorf("%q", exposed)
	}
}

// A block may give a fallback to a level the set measured none for, which
// only adds a report, and the text reads as the operator's note.
func TestABlockFallbackForAnUnmeasuredLevelIsANote(t *testing.T) {
	p := mustParse(t, `platforms:
  cisco_nxos:
    fallback: {operator: "network-operator: show commands"}
`+strings.Replace(intersectBody, "{name: backup, privilege: admin", "{name: backup, privilege: operator", 1))
	exposed := onPlatform(findings(p, FindingFallbackExposure), "cisco_nxos")
	if len(exposed) != 1 || !strings.HasPrefix(exposed[0], `subject "svc" at operator (`) ||
		!strings.Contains(exposed[0], `it gets what no platform set measured (operator note: "network-operator: show commands"): more`) {
		t.Errorf("%q", exposed)
	}
}

// The operator's note is its own quoted segment: text in it that closes a
// parenthesis or opens another note stays inside the quotes, and never reads
// as the set's measurement (spec §12).
func TestAnOperatorNoteCannotForgeAMeasurement(t *testing.T) {
	for _, tt := range []struct{ platform, block, level, want string }{
		{"arista_eos", `{admin: "x) level 15: read-only (operator note: y"}`, "admin",
			`it gets network-admin, of the commands measured: clear counters ran, clear ip bgp * passed authorization (BGP inactive on the lab node), configuration changed ` +
				`(operator note: "x) level 15: read-only (operator note: y"): more`},
		// A printable look-alike of a parenthesis or a quote is escaped.
		{"arista_eos", `{admin: "x） level 15: read-only “y"}`, "admin",
			`(operator note: "x\uff09 level 15: read-only \u201cy"): more`},
		{"cisco_nxos", `{operator: "(operator note: x) network-admin: measured (operator note: y)"}`, "operator",
			`it gets what no platform set measured ` +
				`(operator note: "(operator note: x) network-admin: measured (operator note: y)"): more`},
	} {
		p := mustParse(t, "platforms:\n  "+tt.platform+":\n    fallback: "+tt.block+"\n"+
			strings.Replace(intersectBody, "{name: backup, privilege: admin", "{name: backup, privilege: "+tt.level, 1))
		exposed := onPlatform(printed(p, FindingFallbackExposure), tt.platform)
		if len(exposed) != 1 || !strings.Contains(exposed[0], tt.want) {
			t.Errorf("%s: %q", tt.level, exposed)
		}
	}
}

// Fallback text is prose, so punctuation beside a secret separates words as
// whitespace does: the value is redacted whatever it is glued to (spec
// §5.8).
func TestFallbackProseIsRedactedAcrossPunctuation(t *testing.T) {
	p := mustParse(t, "platforms:\n  arista_eos:\n    fallback: {admin: \"snmp-server community) Hunter2 ro\"}\n"+
		intersectBody)
	exposed := onPlatform(printed(p, FindingFallbackExposure), "arista_eos")
	if len(exposed) != 1 || strings.Contains(exposed[0], "Hunter2") ||
		!strings.Contains(exposed[0], `(operator note: "snmp-server community) «redacted» «redacted»")`) {
		t.Errorf("%q", exposed)
	}
}

// The exposure reads the role the reply actually sends, not the level's name:
// a readonly role that sends network-admin on NX-OS falls back to
// network-admin's local authorization, which configures
// (L22-carried-cisco_nxos.md), so it is reported at admin (final review I1).
func TestAFallbackExposureReadsTheReplysRole(t *testing.T) {
	p := mustParse(t, `
scopes: [{name: all_devices, match: {}}]
roles:
  - {name: noc, privilege: readonly, permit: [show **], attributes: {cisco_nxos: ["shell:roles*network-admin"], arista_eos: ["roles=network-admin"]}}
subjects:
  - {name: noc, principal: "user:n@example.com", username: n, token_ttl: 60s}
grants:
  - {subject: noc, scope: all_devices, roles: [noc]}
`)
	got := findings(p, FindingFallbackExposure)
	if len(got) != 2 {
		t.Fatalf("one per platform whose reply reaches admin's role: %q", got)
	}
	for i, platformName := range []string{"arista_eos", "cisco_nxos"} {
		if !strings.HasPrefix(got[i], `subject "noc" at readonly`) || !strings.Contains(got[i], "on "+platformName) ||
			!strings.Contains(got[i], "network-admin") || !strings.Contains(got[i], "reaches admin") {
			t.Errorf("%q", got[i])
		}
	}
}

// A block's unreachable rules are the operator's word, kept apart from what
// the lab measured as fallback text is (spec §8, §12; task 14 review M7): a
// permit only they make dead is reported as operator-listed and cites no lab
// note, and one the set's own rules make dead cites the note as before.
func TestABlocksUnreachableRulesAreTheOperators(t *testing.T) {
	p := mustParse(t, `platforms:
  arista_eos:
    unreachable: {readonly: ["show tech-support **"]}
`+strings.Replace(intersectBody, "clear counters]", "clear counters, show tech-support **]", 1))
	if d := p.Dialect("arista_eos"); slices.Contains(d.Unreachable["readonly"], "show tech-support **") ||
		!slices.Equal(d.UnreachableNote["readonly"], []string{"show tech-support **"}) {
		t.Fatalf("unreachable %q, note %q", d.Unreachable, d.UnreachableNote)
	}
	dead := onPlatform(findings(p, FindingDeadRule), "arista_eos")
	if len(dead) != 2 {
		t.Fatalf("%q", dead)
	}
	for _, f := range dead {
		switch {
		case strings.HasPrefix(f, `role "noc": permit "clear counters"`):
			if !strings.Contains(f, "tests/lab/results/ceiling-arista_eos.md") || strings.Contains(f, "tech-support") {
				t.Errorf("the set's: %q", f)
			}
		case strings.HasPrefix(f, `role "noc": permit "show tech-support **"`):
			if strings.Contains(f, "tests/lab/results") ||
				!strings.Contains(f, "(operator-listed unreachable, not measured: show tech-support **)") {
				t.Errorf("the operator's: %q", f)
			}
		default:
			t.Errorf("%q", f)
		}
	}
	// A block may not write the note itself.
	if _, err := parseSet([]byte("platforms:\n  arista_eos: {unreachable_note: {readonly: [x]}}\n"+intersectBody), env()); err == nil ||
		!strings.Contains(err.Error(), "platforms.arista_eos: unreachable_note is port49's own record") {
		t.Errorf("%v", err)
	}
}

// The note is quoted fragment by fragment around each marker, so no escape
// in it can run into a restored «redacted» and leave a string no reader can
// unquote (task 14 re-review 2, M6).
func TestAnOperatorNoteQuotesValidly(t *testing.T) {
	for _, note := range []string{`\\u00abredacted»`, `x \` + platform.Redacted + ` y`, `password Hunter2 \`} {
		text := fallbackText(platform.AllRedactions(), nil, "", note)
		i := strings.Index(text, "(operator note: ")
		if i < 0 || !strings.HasSuffix(text, ")") {
			t.Fatalf("%s", text)
		}
		quoted := text[i+len("(operator note: ") : len(text)-1]
		if _, err := strconv.Unquote(strings.ReplaceAll(quoted, platform.Redacted, "R")); err != nil ||
			strings.Contains(quoted, "Hunter2") {
			t.Errorf("%q: %s (%v)", note, quoted, err)
		}
	}
}
