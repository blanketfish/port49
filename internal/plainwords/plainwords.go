// Package plainwords finds the words an alert or a refusal may not say to an operator. Tests use it.
package plainwords

import "regexp"

// jargon is the shorthand docs/site/contributing/docs-style.md replaces, the design's other names for
// port49's parts, and references to the design. The person reading has just been woken up.
var jargon = regexp.MustCompile(`(?i)\b(circuits?|breakers?|fence[ds]?|runners?|witness records?|keyspaces?|takeovers?|` +
	`ceilings?|heals?|healed|goes dark|gone dark|cut regions?|holds the line|pins?|pinned|` +
	`fail(s|ed)?[- ](closed|open)|ledgers?|mint gates?|sheds?|shedding|compositions?|projections?|` +
	`generic adapters?|re-?index(ed)?|marks?|quarantined?|decisions? \d+|rulings? \d+|L\d+|lab cells?|` +
	`plan \d+[a-z]?|x509 verifiers?|trust anchors?|token namespaces?)\b|\b(spec|design) §|—`)

// codeSpan is a name the operator types or looks up (a command, a config key, a log field), which is
// exempt: `session.staleness_ceiling` is what the setting is called.
var codeSpan = regexp.MustCompile("`[^`]*`")

// Find is each banned word in text outside its code spans.
func Find(text string) []string {
	return jargon.FindAllString(codeSpan.ReplaceAllString(text, ""), -1)
}
