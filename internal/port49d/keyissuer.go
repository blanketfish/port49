package port49d

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/advice"
	"github.com/blanketfish/port49/internal/cmdhelp"
	"github.com/blanketfish/port49/internal/issuer"
)

// issuingCAMaxInput is the most a step reads from standard input: a Secret with a CA is a few KiB.
const issuingCAMaxInput = 1 << 20

// secretNameRe is a Kubernetes name for a Secret: a DNS subdomain.
var secretNameRe = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

const esoMark = "reconcile.external-secrets.io/"

const (
	lastApplied = "kubectl.kubernetes.io/last-applied-configuration"
	esoPage     = "https://blanketfish.github.io/port49/latest/operate/keys/issuing-ca/#rotate-issuing-ca"
)

// issuingCA is `port49d key issuing-ca new|stage|switch|finish`: the broker's issuing CA as the files of a Kubernetes
// Secret or of one secret in a secrets manager. It writes the result to standard output, for a pipe, and
// refuses a terminal. Everything is built before the one write, so an error prints nothing there.
func (k keyRun) issuingCA(args []string) int {
	flags := flag.NewFlagSet("port49d key issuing-ca", flag.ContinueOnError)
	setHelp(flags, k.err)
	const say = "say what to do: new, stage, switch or finish"
	if len(args) == 0 {
		return cmdhelp.Wrong(flags, say)
	}
	switch args[0] {
	case "new":
		return k.issuingCANew(args[1:])
	case "stage", "switch", "finish":
		return k.issuingCAStep(args[0], args[1:])
	case "-h", "-help", "--help":
		flags.Usage()
		return 2
	}
	return cmdhelp.Wrong(flags, say)
}

// refuseTerminal is the refusal to print a key to a terminal, with the command that pipes it. It is exit 1,
// and is said before anything is read or made.
func (k keyRun) refuseTerminal(name, pipe string) int {
	return k.fail("%s: standard output is a terminal, and this prints a private key. Pipe it to where it goes, for example:\n  %s", name, pipe)
}

func (k keyRun) issuingCANew(args []string) int {
	flags := flag.NewFlagSet("port49d key issuing-ca new", flag.ContinueOnError)
	setHelp(flags, k.err)
	name := flags.String("secret", "port49-issuing-ca", "The name of the Kubernetes Secret.")
	asJSON := flags.Bool("json", false, "Print one JSON object of file name to PEM text, for a secrets manager, in place of a Secret.")
	if !parseAll(flags, args) {
		return 2
	}
	explicit := false
	flags.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "secret" })
	if *asJSON && explicit {
		return cmdhelp.Wrong(flags, "--json prints no Secret, so --secret has nothing to name")
	}
	if !*asJSON && (len(*name) > 253 || !secretNameRe.MatchString(*name)) {
		return k.fail("issuing-ca new: --secret must be a Kubernetes name: lowercase letters, digits, - and ., up to 253 characters")
	}
	if stdoutIsTerminal(k.out) {
		if *asJSON {
			return k.refuseTerminal("issuing-ca new", "port49d key issuing-ca new --json | vault kv put -mount=secret -cas=0 port49/issuing-ca -")
		}
		return k.refuseTerminal("issuing-ca new", "port49d key issuing-ca new | kubectl -n port49 create -f -")
	}
	set, err := issuer.NewSet(time.Now())
	if err != nil {
		return k.fail("issuing-ca new: %v", err)
	}
	var body []byte
	if *asJSON {
		body, err = flatJSON(set)
	} else {
		body, err = newSecretJSON(*name, set)
	}
	if err != nil {
		return k.fail("issuing-ca new: %v", err)
	}
	cur, _, _ := set.Fingerprints()
	if *asJSON {
		fmt.Fprintf(k.err, "port49d key issuing-ca: made the issuing CA %s, as one JSON object of file name to PEM text. "+
			"Put it in your secrets manager as one secret; the writing command must refuse to overwrite.\n", cur)
	} else {
		fmt.Fprintf(k.err, "port49d key issuing-ca: made the issuing CA %s, as the Secret %s. Create it once with "+
			"`kubectl create`, never `apply`: create refuses a Secret that is there already, so a second run can't replace the CA.\n", cur, *name)
	}
	return k.write(body)
}

// issuingCAStep is stage, switch or finish: the Secret or flat JSON on standard input, changed by one step.
func (k keyRun) issuingCAStep(step string, args []string) int {
	flags := flag.NewFlagSet("port49d key issuing-ca "+step, flag.ContinueOnError)
	setHelp(flags, k.err)
	if !parseAll(flags, args) {
		return 2
	}
	name := "issuing-ca " + step
	if stdoutIsTerminal(k.out) {
		return k.refuseTerminal(name, fmt.Sprintf("kubectl -n port49 get secret port49-issuing-ca -o json | port49d key %s | kubectl replace -f -", name))
	}
	raw, err := io.ReadAll(io.LimitReader(k.env.in, issuingCAMaxInput+1))
	switch {
	case err != nil:
		return k.fail("%s: reading standard input: %v", name, reason(err))
	case len(raw) > issuingCAMaxInput:
		return k.fail("%s: the input is too big for a Secret that holds a CA (over 1 MiB): look at the command before the pipe", name)
	case len(bytes.TrimSpace(raw)) == 0:
		return k.fail("%s: nothing came in: look at the error of the command before the pipe", name)
	}
	doc, err := decodeIssuingCA(raw)
	if err != nil {
		return k.fail("%s: %v", name, err)
	}
	now := time.Now()
	var next issuer.Set
	switch step {
	case "stage":
		next, err = doc.set.Stage(now)
	case "switch":
		next, err = doc.set.Switch(now)
	default:
		next, err = doc.set.Finish(now)
	}
	var done issuer.AlreadyDone
	if errors.As(err, &done) {
		// The Secret is in this step's state already, a run was cut after it changed. Nothing changes, and the chain goes on to the restart.
		body, encErr := doc.encode(next)
		if encErr != nil {
			return k.fail("%s: %v", name, encErr)
		}
		fmt.Fprint(k.err, issuingCARepeatSaid(step, done.Done, doc.secret == nil))
		return k.write(body)
	}
	if err != nil {
		return k.fail("%s: %v", name, err)
	}
	body, err := doc.encode(next)
	if err != nil {
		return k.fail("%s: %v", name, err)
	}
	cur, nxt, prev := next.Fingerprints()
	fmt.Fprint(k.err, issuingCAStepSaid(step, cur, nxt, prev, doc.secret == nil))
	return k.write(body)
}

// issuingCAStepSaid is what a step did and what comes next, each on its own line.
//
// manager is set for flat JSON, the form of a secret in a secrets manager. Some keep older versions (Vault's KV version 2 does), so the old key
// is not gone there until those versions are destroyed, and until then it still signs certificates that every broker accepts.
func issuingCAStepSaid(step, cur, nxt, prev string, manager bool) string {
	switch step {
	case "stage":
		return fmt.Sprintf("port49d key issuing-ca: staged the issuing CA %s; %s still signs.\n"+
			"Next: restart every broker, "+advice.StoreFirst+", and go on only when each logs \"trusting the staged next CA too\". Then run switch.\n", nxt, cur)
	case "switch":
		return fmt.Sprintf("port49d key issuing-ca: switched: %s signs from now on, and %s is kept as the previous CA, so what it signed still works. "+oldKeyGone(manager)+"\n"+
			"Next: restart every broker, one after the other, "+advice.StoreFirst+", and wait until every certificate the old CA signed has expired "+
			"(certificate_lifetime after the last restart). Then run finish.\n", cur, prev)
	}
	said := fmt.Sprintf("port49d key issuing-ca: finished: only %s is trusted once every broker has restarted; until a broker does, it still trusts the old CA. "+
		"If %s is the CA you meant to replace, it was not replaced: run stage.\n"+
		"Next: restart every broker, "+advice.StoreFirst+". See which pods started since: "+podsRestarted+"\n", cur, cur)
	if manager {
		said += "Then destroy the older versions of this secret in your secrets manager: they hold the old CA's key, and until a broker restarts it trusts the old CA.\n"
	}
	return said
}

func oldKeyGone(manager bool) string {
	if manager {
		return "The old key is gone from this copy, but a secrets manager that keeps older versions keeps it there: destroy them when you run finish."
	}
	return "The old key is gone."
}

// podsRestarted is the command that shows when each broker pod started, which is what tells whether a restart came after a step.
const podsRestarted = "kubectl -n port49 get pods -l app.kubernetes.io/component=broker -o custom-columns=POD:.metadata.name,STARTED:.status.startTime"

// removeStagedCommand takes the staged pair out of the Secret, for the leaked-key case; it prints nothing of the Secret.
const removeStagedCommand = `kubectl -n port49 patch secret port49-issuing-ca --type=json -p '[{"op":"remove","path":"/data/issuing-ca-next.pem"},{"op":"remove","path":"/data/issuing-ca-next.key"}]'`

// issuingCARepeatSaid is what a step says when the files are in its state already: nothing changed, and the restart still has to come.
func issuingCARepeatSaid(step, done string, manager bool) string {
	said := fmt.Sprintf("port49d key issuing-ca: %s: %s. Nothing was changed.\n", step, done)
	switch step {
	case "stage":
		if manager {
			said += "To remove both staged files: write the secret again in your secrets manager without the fields " + issuer.NextCertFile + " and " + issuer.NextKeyFile + ".\n"
		} else {
			said += "To remove both staged files: " + removeStagedCommand + "\n"
		}
		said += "Next: restart every broker, " + advice.StoreFirst + ", and go on only when each logs \"trusting the staged next CA too\". Then run switch.\n"
	case "switch":
		said += "Next: restart every broker, one after the other, " + advice.StoreFirst + ". A broker that wasn't restarted still signs with the old CA.\n"
	default:
		said += "If this Secret was finished by an earlier run, a broker that wasn't restarted since still trusts the old CA, and so does anyone who holds its key. " +
			"Restart every broker, " + advice.StoreFirst + ".\n"
	}
	return said + "See which pods started since: " + podsRestarted + "\n"
}

// write is the one write to standard output.
func (k keyRun) write(body []byte) int {
	if _, err := k.out.Write(body); err != nil {
		return k.fail("writing standard output: %v", reason(err))
	}
	return 0
}

// flatJSON is set as one JSON object of file name to PEM text.
func flatJSON(set issuer.Set) ([]byte, error) {
	m := make(map[string]string, len(set))
	for n, v := range set {
		m[n] = string(v)
	}
	b, err := json.MarshalIndent(m, "", "  ")
	return append(b, '\n'), err
}

// newSecretJSON is the manifest of a Secret that holds set. It names no namespace, so kubectl -n decides.
func newSecretJSON(name string, set issuer.Set) ([]byte, error) {
	data := map[string]string{}
	for n, v := range set {
		data[n] = base64.StdEncoding.EncodeToString(v)
	}
	b, err := json.MarshalIndent(map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
		"metadata": map[string]any{"name": name}, "data": data}, "", "  ")
	return append(b, '\n'), err
}

// issuingCADoc is what a step read: the CA's files, and how to put the result back in the form it came.
type issuingCADoc struct {
	set issuer.Set
	// secret is the whole Secret, nil for flat JSON.
	secret map[string]json.RawMessage
	meta   map[string]any
}

// decodeIssuingCA reads a Secret (what kubectl get -o json prints) or flat JSON of text. Its errors never hold
// the input.
func decodeIssuingCA(raw []byte) (*issuingCADoc, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, errors.New("the input isn't JSON: put -o json on kubectl get, or give the secrets manager's JSON")
	}
	d := &issuingCADoc{set: issuer.Set{}}
	var kind string
	if v, ok := top["kind"]; ok {
		_ = json.Unmarshal(v, &kind)
	}
	if kind != "Secret" {
		for n, v := range top {
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return nil, errors.New("every value of the JSON must be text, a file's PEM; this one isn't a Secret either")
			}
			d.set[n] = []byte(s)
		}
		return d, nil
	}
	d.secret = top
	if v, ok := top["stringData"]; ok && string(bytes.TrimSpace(v)) != "null" && string(bytes.TrimSpace(v)) != "{}" {
		return nil, errors.New("the Secret has stringData, which kubectl get doesn't print: use the output of kubectl get -o json as it is")
	}
	if v, ok := top["metadata"]; ok {
		md := json.NewDecoder(bytes.NewReader(v))
		md.UseNumber()
		if err := md.Decode(&d.meta); err != nil {
			return nil, errors.New("the Secret's metadata isn't an object")
		}
	}
	for _, field := range []string{"labels", "annotations"} {
		m, _ := d.meta[field].(map[string]any)
		for key := range m {
			if strings.HasPrefix(key, esoMark) {
				return nil, fmt.Errorf("External Secrets fills this Secret and would undo the change. Change it in your secrets manager: %s", esoPage)
			}
		}
	}
	var data map[string]string
	if v, ok := top["data"]; ok {
		if err := json.Unmarshal(v, &data); err != nil {
			return nil, errors.New("the Secret's data isn't a set of base64 text")
		}
	}
	for n, v := range data {
		b, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("the Secret's entry %q isn't base64", n)
		}
		d.set[n] = b
	}
	return d, nil
}

// encode is next in the form the input had. A Secret keeps all but data, and the annotation that can hold the
// old key.
func (d *issuingCADoc) encode(next issuer.Set) ([]byte, error) {
	if d.secret == nil {
		return flatJSON(next)
	}
	out := make(map[string]json.RawMessage, len(d.secret))
	for k, v := range d.secret {
		out[k] = v
	}
	data := make(map[string]string, len(next))
	for n, v := range next {
		data[n] = base64.StdEncoding.EncodeToString(v)
	}
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	out["data"] = b
	if d.meta != nil {
		if ann, ok := d.meta["annotations"].(map[string]any); ok {
			delete(ann, lastApplied)
			if len(ann) == 0 {
				delete(d.meta, "annotations")
			}
		}
		if out["metadata"], err = json.Marshal(d.meta); err != nil {
			return nil, err
		}
	}
	body, err := json.MarshalIndent(out, "", "  ")
	return append(body, '\n'), err
}
