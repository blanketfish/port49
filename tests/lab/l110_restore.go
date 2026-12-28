//go:build lab

package lab

import (
	"crypto/rand"
	"encoding/hex"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// L110: a device put back from an Oxidized backup, by the steps of examples/oxidized/README.md ("Put a device back from a backup").
// This file is the part that needs no device: finding the marks in a backup, putting values back, comparing two running
// configurations, and keeping every value out of a note. A value is made at run time and is never in a note, a log or an argument.

// restoreMark finds what Oxidized or Junos put where a secret was: Oxidized's `<... hidden>` and `<... removed>`, and Junos's own
// `/* SECRET-DATA */`.
var restoreMark = regexp.MustCompile(`<(?:secret hidden|secret removed|configuration removed|radius secret hidden|hidden)>|/\* SECRET-DATA \*/`)

// restorePageTable is what the page's table says to set again, by kind, for each platform. A kind that a backup lacks and that is
// not here is a secret the page does not name.
var restorePageTable = map[string][]string{
	"arista_eos":            {"local_password"},
	"cisco_nxos":            {"tacacs_radius_key", "local_password", "snmp_secret"},
	"cisco_iosxe":           {"tacacs_radius_key", "local_password", "enable_or_root_password"},
	"juniper_vjunos-router": {"tacacs_radius_key", "enable_or_root_password", "local_password"},
	"juniper_vsrx":          {"tacacs_radius_key", "enable_or_root_password", "local_password"},
}

// restorer holds the values to put back. TacacsKey is what port49 holds for the lab's device (the shared secret), and
// BreakglassPassword the account's password (published lab constants, which a login needs); Gen makes every other value.
type restorer struct {
	TacacsKey, BreakglassUser, BreakglassPassword, BreakglassHash string
	Gen                                                           func() string
}

// restoreReport counts, by kind, the marked statements found, those a value was put back in, those that still hold a mark, and the
// lines added (a Junos backup has no mark where a TACACS+ secret was). Values lists every value written, for the leak check, and
// is never printed.
type restoreReport struct {
	Found, Put, Left, Added map[string]int
	Values                  []string
}

func newRestoreReport() restoreReport {
	return restoreReport{Found: map[string]int{}, Put: map[string]int{}, Left: map[string]int{}, Added: map[string]int{}}
}

func randomString(alphabet string, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// randomValue is a value of 24 hex digits.
func randomValue() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// randomHash has the form of a SHA-512 crypt hash, for a password nobody knows.
func randomHash() string {
	const alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	return "$6$" + randomString(alphabet, 8) + "$" + randomString(alphabet, 86)
}

var (
	textMarkedKeyword = regexp.MustCompile(`(?i)\b(secret|password|key)(\s+(?:\d+|sha512|md5))?\s+(?:` + restoreMark.String() + `)`)
	anyRestoreMark    = regexp.MustCompile(restoreMark.String())
)

// restoreFromBackup follows steps 2 and 3 of the page on a backup: each marked statement gets a value, a Junos backup gets the lines
// for the TACACS+ secrets it lacks. A mark that was found and not replaced stays in the text and is counted in Left.
func restoreFromBackup(backup string, r restorer) (string, restoreReport) {
	rep := newRestoreReport()
	lines := strings.Split(strings.ReplaceAll(backup, "\r", ""), "\n")
	for _, st := range configStatements(strings.Join(lines, "\n")) {
		line := lines[st.Idx]
		if !anyRestoreMark.MatchString(line) {
			continue
		}
		kind, masked, ok := classifyStatement(st.Key)
		if !ok || !masked {
			rep.Found["unknown"]++
			rep.Left["unknown"]++
			continue
		}
		rep.Found[kind]++
		path, _, _ := strings.Cut(st.Key, "\x00")
		if nl, put := putValueBack(line, kind, path, r, &rep); put {
			lines[st.Idx] = nl
			rep.Put[kind]++
		} else {
			rep.Left[kind]++
		}
	}
	if isBraceFormat(backup) {
		lines = addMissingTacplusSecrets(lines, r, &rep)
	}
	return strings.Join(lines, "\n"), rep
}

// putValueBack writes values in the marks of one line.
func putValueBack(line, kind, path string, r restorer, rep *restoreReport) (string, bool) {
	isBreakglass := strings.Contains(line, "username "+r.BreakglassUser+" ") ||
		slices.Contains(strings.Split(path, "\x1f"), "user "+r.BreakglassUser)
	value := func(junos bool) string {
		var v string
		switch {
		case kind == "tacacs_radius_key":
			v = r.TacacsKey
		case isBreakglass && junos:
			v = r.BreakglassHash
		case isBreakglass:
			v = r.BreakglassPassword
		case junos && (kind == "local_password" || kind == "enable_or_root_password"):
			v = randomHash()
		default:
			v = r.Gen()
		}
		rep.Values = append(rep.Values, v)
		return v
	}
	if strings.Contains(line, "/* SECRET-DATA */") {
		return strings.Replace(line, "/* SECRET-DATA */", `"`+value(true)+`"`, 1), true
	}
	out := line
	if m := textMarkedKeyword.FindStringSubmatchIndex(out); m != nil {
		kw := out[m[2]:m[3]]
		out = out[:m[0]] + kw + " 0 " + value(false) + out[m[1]:]
	}
	// what is left (an SNMP community, the words after `auth` and `priv`) takes a value in place of each mark
	for anyRestoreMark.MatchString(out) {
		loc := anyRestoreMark.FindStringIndex(out)
		out = out[:loc[0]] + value(false) + out[loc[1]:]
	}
	return out, true
}

// addMissingTacplusSecrets puts a `secret` line in each Junos TACACS+ server block that has none: under `system tacplus-server`
// and under `system accounting destination tacplus server`. The page's step 2 says to add these, because the backup has no mark
// for them.
func addMissingTacplusSecrets(lines []string, r restorer, rep *restoreReport) []string {
	type open struct {
		text string
		at   int
	}
	var stack []open
	type insertion struct {
		after  int
		indent string
	}
	var ins []insertion
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasSuffix(t, "{"):
			text := strings.TrimSpace(strings.TrimSuffix(t, "{"))
			parent, grand := "", ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1].text
			}
			if len(stack) > 1 {
				grand = stack[len(stack)-2].text
			}
			isServer := (parent == "tacplus-server") ||
				((parent == "server" || strings.HasPrefix(parent, "server ")) && grand == "tacplus") ||
				(strings.HasPrefix(text, "tacplus-server ") && parent == "system")
			if isServer && !blockHasSecret(lines, i) {
				ins = append(ins, insertion{i, ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))] + "    "})
			}
			stack = append(stack, open{text, i})
		case strings.HasPrefix(t, "}"):
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	for j := len(ins) - 1; j >= 0; j-- {
		v := r.TacacsKey
		rep.Values = append(rep.Values, v)
		line := ins[j].indent + `secret "` + v + `";`
		lines = append(lines[:ins[j].after+1], append([]string{line}, lines[ins[j].after+1:]...)...)
		rep.Added["tacacs_radius_key"]++
	}
	return lines
}

// blockHasSecret reports a `secret` statement inside the block whose header is lines[at].
func blockHasSecret(lines []string, at int) bool {
	depth := 0
	for i := at; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if strings.HasSuffix(t, "{") {
			depth++
		}
		if strings.HasPrefix(t, "}") {
			depth--
			if depth == 0 {
				return false
			}
		}
		if depth > 0 && i > at && strings.HasPrefix(t, "secret ") {
			return true
		}
	}
	return false
}

// runningDiff is two running configurations compared line by line: the lines that are not secrets and are in one and not the other,
// and, by kind, the secret statements that one has and the other lacks. A secret's value is never compared (a device shows it
// encoded, and differently each time).
type runningDiff struct {
	Differ                     int
	SecretMissing, SecretAdded map[string]int
}

func diffRunning(before, after string) runningDiff {
	split := func(cfg string) (others map[string]int, secrets map[string]int) {
		others, secrets = map[string]int{}, map[string]int{}
		for _, l := range configLines(cfg) {
			if kind, _, ok := classifyStatement(l); ok {
				secrets[kind]++
				continue
			}
			others[l]++
		}
		return
	}
	bo, bs := split(before)
	ao, as := split(after)
	d := runningDiff{SecretMissing: map[string]int{}, SecretAdded: map[string]int{}}
	for l, n := range bo {
		if n > ao[l] {
			d.Differ += n - ao[l]
		}
	}
	for l, n := range ao {
		if n > bo[l] {
			d.Differ += n - bo[l]
		}
	}
	for _, k := range secretKinds {
		if bs[k] > as[k] {
			d.SecretMissing[k] = bs[k] - as[k]
		}
		if as[k] > bs[k] {
			d.SecretAdded[k] = as[k] - bs[k]
		}
	}
	return d
}

// restoreWindow is the length of the pieces of a value that are hidden on their own, and only a piece with a digit or a sign in it:
// a run of letters alone could be an ordinary word of the device's text ("commit"), which is never hidden.
const restoreWindow = 8

// hidablePiece says whether a piece of a value may be hidden on its own.
func hidablePiece(p string) bool { return strings.ContainsAny(p, "0123456789$./+=") }

// maskRestoreValues hides every value that was made for the run, and every secret-bearing word of a configuration capture, in text
// that may reach a note: a device's reply to a refused line may quote the line.
func maskRestoreValues(s string, values []string) string {
	for _, v := range values {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "<value>")
		}
	}
	s = l110HashToken.ReplaceAllString(s, "<hash>")
	// A device may echo a value in another form: NX-OS shortens a long token, Junos prints the token it stopped at. So every piece
	// of a long value that is restoreWindow characters or more is hidden too, wherever it appears.
	for _, v := range values {
		for i := 0; len(v) >= 12 && i+restoreWindow <= len(v); i++ {
			if p := v[i : i+restoreWindow]; hidablePiece(p) {
				s = strings.ReplaceAll(s, p, "<value>")
			}
		}
	}
	return redactConfigCapture(hideKeys(s))
}

// pageGaps compares what a device lost (kinds that its running configuration holds with a value and the backup does not) with
// the page's row for the platform: the kinds the page does not name, and the kinds it names that nothing was lost of.
func pageGaps(platformName string, lost []string) (notNamed, namedButNotLost []string) {
	row := restorePageTable[platformName]
	for _, k := range lost {
		if !slices.Contains(row, k) {
			notNamed = append(notNamed, k)
		}
	}
	for _, k := range row {
		if !slices.Contains(lost, k) {
			namedButNotLost = append(namedButNotLost, k)
		}
	}
	return
}

// lostKinds are the kinds of which the running configuration holds more statements with a value than the backup does.
func lostKinds(running, backup string) []string {
	r, b := secretCounts(running), secretCounts(backup)
	var out []string
	for _, k := range secretKinds {
		if r[k].WithValue > b[k].WithValue {
			out = append(out, k)
		}
	}
	return out
}

// serveOnce serves the file at path to the device alone, at most three times, on a port of addr that the system chooses, and stops. The file is
// the restored copy: the device pulls it, because the lab's devices have no other way to receive a file that the harness has not
// already used. url never holds a value.
type onceServer struct {
	URL   string
	Done  <-chan struct{}
	Close func()
	mu    sync.Mutex
	hits  int
}

func serveOnce(bind, deviceIP, urlPath, file string) (*onceServer, error) {
	ln, err := net.Listen("tcp", bind+":0")
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	s := &onceServer{Done: done}
	var once sync.Once
	finish := func() { once.Do(func() { close(done) }) }
	mux := http.NewServeMux()
	mux.HandleFunc(urlPath, func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.mu.Lock()
		if host == deviceIP {
			s.hits++ // a device that retries a transfer asks again; three asks are all it gets
		}
		allowed := host == deviceIP && s.hits <= 3
		s.mu.Unlock()
		if !allowed {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, file)
		finish()
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	s.URL = "http://" + ln.Addr().String() + urlPath
	s.Close = func() { _ = srv.Close(); finish() }
	return s, nil
}

// restoreOrder lists the kinds of a count map in the fixed order, for a note.
func restoreOrder(m map[string]int) []string {
	keys := slices.Collect(maps.Keys(m))
	slices.SortFunc(keys, func(a, b string) int {
		return slices.Index(append(slices.Clone(secretKinds), "unknown"), a) - slices.Index(append(slices.Clone(secretKinds), "unknown"), b)
	})
	return keys
}

// restoreSentence is what a note says of a restore: kinds from the fixed list and numbers, never a line or a value.
func restoreSentence(rep restoreReport) string {
	part := func(label string, m map[string]int) string {
		if len(m) == 0 {
			return label + " none"
		}
		var ps []string
		for _, k := range restoreOrder(m) {
			ps = append(ps, k+" "+itoa(m[k]))
		}
		return label + " " + strings.Join(ps, ", ")
	}
	return part("marks found:", rep.Found) + "; " + part("values put back:", rep.Put) + "; " + part("still marked:", rep.Left) + "; " + part("lines added:", rep.Added)
}

func itoa(n int) string { return strconv.Itoa(n) }
