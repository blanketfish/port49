//go:build lab

package lab

import (
	"regexp"
	"strings"
	"time"
)

// L100's per-platform words: how XR's prompt reads, and how a line's answer is graded. They are the hooks on l98Env
// (promptOf, classify) that L98 leaves nil. Nothing here talks to a device.

// l100XRPrompt is an XR prompt of node: `RP/0/RP0/CPU0:xrd1#`, and in configuration mode `RP/0/RP0/CPU0:xrd1(config)#` or
// `...(config-tacacs-host)#`. L98's matcher wants the line to start with the node, which XR's never does.
func l100XRPrompt(node string) *regexp.Regexp {
	return regexp.MustCompile(`^RP/\d+/[A-Za-z0-9]+/CPU\d+:` + regexp.QuoteMeta(node) + `(\(config[A-Za-z0-9_-]*\))?#$`)
}

// l100NXPrompt is an NX-OS prompt of node: `nx1#`, and in configuration mode `nx1(config)#` or `nx1(config-if)#`.
func l100NXPrompt(node string) *regexp.Regexp {
	return regexp.MustCompile(`^` + regexp.QuoteMeta(node) + `(\(config[A-Za-z0-9_-]*\))?#$`)
}

// l100XRPromptOf is l98PromptOf for XR: the words between the echoed line and a prompt of the node, and the prompt. ok is
// false until the last line is a prompt of this node.
func l100XRPromptOf(seg, node string) (said, prompt string, ok bool) {
	seg = l100StripLog(seg) // a message the router prints by itself is neither a prompt nor an answer
	parts := strings.Split(strings.ReplaceAll(l96Clean(seg), "\r", ""), "\n")
	for len(parts) > 0 && strings.TrimSpace(parts[len(parts)-1]) == "" && len(parts) > 2 {
		parts = parts[:len(parts)-1] // blank lines a taken-out log message leaves after the prompt
	}
	if len(parts) < 2 {
		return "", "", false
	}
	last := strings.TrimSpace(parts[len(parts)-1])
	if l100XRPrompt(node).MatchString(last) {
		return strings.TrimSpace(strings.Join(parts[1:len(parts)-1], "\n")), last, true
	}
	return "", "", false
}

// l100Asked is a line that asks the person something: NX-OS may, at an `aaa` line (a belief this entry measures), and XR does at `end` with lines uncommitted. The
// harness neither answers it by chance with the next line nor waits for it for ever: it is its own result, "asked".
var l100Asked = regexp.MustCompile(`(?i)\((?:yes/no(?:/cancel)?|y/n)\)|\[(?:yes/no|y/n)\]|\(yes/no/cancel\)`)

// l100Classify is the grading of one line's answer for a platform family ("xr" or "nxos"): "refused", "asked" (NX-OS) or
// "accepted". It is l98Classify with what each family adds: XR's failed commit (which reverts the change and says so in a
// line that holds none of L98's phrases), and the asked result.
func l100Classify(family string) func(said string) string {
	extra := l73ExtraMarks(family)
	if family == "xr" {
		// XRd's own words when it refuses a command by itself, with no word to port49 (QUAL-XRd-control-plane-26.1.1-cisco_xrd-no-priv-lvl.md).
		extra = append(extra[:len(extra):len(extra)], "This command is not authorized")
	}
	return func(said string) string {
		for _, ln := range strings.Split(said, "\n") {
			if l100Asked.MatchString(ln) {
				return "asked"
			}
		}
		// l73's marks hold "Invalid command" (NX-OS) and "Failed to commit" (XR), which L98's phrases leave out.
		if l73Refusal(said, extra...) != "" {
			return "refused"
		}
		return l98Classify(said)
	}
}

// l100SecretRE is a secret as a device prints it: a keyword, the encryption type, then the value. XR writes `secret 10 $6$...`
// and a type 7 key; NX-OS writes `password 5 $5$...` and a type 7 key. Type 0 is plain text and goes too: the lab's own
// words are constants, but a note never shows a value that follows one of these keywords.
var l100SecretRE = regexp.MustCompile(`(?i)\b(secret|key|password)(\s+)(0|5|6|7|8|9|10)(\s+)\S+`)

// l100Redact is what every line of device output passes through before the harness keeps it: the value after a secret keyword
// goes, and so does any crypt hash.
func l100Redact(s string) string {
	s = l100SecretRE.ReplaceAllString(s, "$1$2$3$4<redacted>")
	return l98MaskHashes(s)
}

// l100NXPromptOf is l98PromptOf for NX-OS, which also ends the wait at a yes/no question: the question leaves no prompt, and a
// wait that ended only at a prompt would end as no_answer. The question is part of the words returned, which is what grades the
// line as asked; the device's last line stands for the prompt.
func l100NXPromptOf(seg, node string) (said, prompt string, ok bool) {
	if said, prompt, ok = l98PromptOf(seg, node); ok {
		return l100Redact(said), prompt, true
	}
	parts := strings.Split(strings.ReplaceAll(l96Clean(seg), "\r", ""), "\n")
	if len(parts) < 2 {
		return "", "", false
	}
	last := strings.TrimSpace(parts[len(parts)-1])
	if !l100Asked.MatchString(last) {
		return "", "", false
	}
	return l100Redact(strings.TrimSpace(strings.Join(parts[1:], "\n"))), last, true
}

// l100NXAnswerNo answers a question with no, once, and waits for the prompt that follows. The harness never answers yes: that
// would agree to something the cell did not choose. The words returned go in the line's note.
func (v *l98Env) l100NXAnswerNo(c *cliConn) string {
	from := len(c.transcript())
	if c.send("no") != nil {
		return " [the harness answered no; the session was closed]"
	}
	if _, _, ok := v.waitPrompt(c, from, 30*time.Second); !ok {
		return " [the harness answered no; no prompt followed]"
	}
	return " [the harness answered no]"
}
