package kind

import "strings"

// SecretCommands are the commands of a block that make one of the named Secrets (`kubectl ... create secret generic NAME ...` or `create secret tls NAME ...`, which may go over several lines
// with a backslash at the end of each), each with `--dry-run=client -o yaml | kubectl apply -f -` at its end: what the pages tell a reader who changes a file
// that is in a Secret by hand ("make it again with the command that made it, and --dry-run=client -o yaml | kubectl apply -f - at its end").
func SecretCommands(block string, names ...string) []string {
	var cmds []string
	var cur []string
	flush := func() {
		if len(cur) == 0 {
			return
		}
		cmd := strings.Join(cur, " ")
		cur = nil
		for _, n := range names {
			if strings.Contains(cmd, " create secret generic "+n+" ") || strings.HasSuffix(cmd, " create secret generic "+n) || strings.Contains(cmd, " create secret tls "+n+" ") {
				cmds = append(cmds, cmd+" --dry-run=client -o yaml | kubectl apply -f -")
				return
			}
		}
	}
	for _, l := range strings.Split(block, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		cont := strings.HasSuffix(l, "\\")
		cur = append(cur, strings.TrimSpace(strings.TrimSuffix(l, "\\")))
		if !cont {
			flush()
		}
	}
	flush()
	return cmds
}
