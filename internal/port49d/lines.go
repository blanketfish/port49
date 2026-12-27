package port49d

import (
	"fmt"
	"io"
	"log"
	"reflect"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/admission"
	"github.com/blanketfish/port49/internal/config"
	"github.com/blanketfish/port49/internal/decision"
	"github.com/blanketfish/port49/internal/platform"
	"github.com/blanketfish/port49/internal/policy"
)

// linePolicy is the policy whose redact: patterns every operator's line is
// read with, beside the built-in ones: the last put in force here. lineValues
// is the config's, the policy's and the inventory's text that holds a secret,
// a refused file's included.
var (
	linePolicy atomic.Pointer[policy.Policy]
	lineValues platform.FileSecrets
)

// redacted is w as stderr and check-config's output are written (spec §5.8).
func redacted(w io.Writer) io.Writer {
	return platform.NewLineRedactor(w, func() []platform.Redaction {
		if p := linePolicy.Load(); p != nil {
			return p.Redactions()
		}
		return platform.AllRedactions()
	}, &lineValues)
}

// logToStderr puts the log package's lines, which the broker's engine and the
// decision log's writer use, through the same redaction.
func logToStderr() { log.SetOutput(stderr) }

// sayExit says the error that ends proc, on stderr with the rest of its lines.
// An error with no text is still said, so that an exit is never silent.
func sayExit(proc string, err error) {
	text := err.Error()
	if strings.TrimSpace(text) == "" {
		text = fmt.Sprintf("stopped with an error that has no text (%T); that is a bug in %s: please report it", err, proc)
	}
	fmt.Fprintf(stderr, "%s: %s\n", proc, text)
}

// hideConfigValues and hideBundleValues give lineValues the text a process is
// about to run from, before anything is said of it.
func hideConfigValues(cfg config.Config) {
	cfg.Notices, cfg.Admission = nil, nil // port49's own sentences
	lineValues.Add(textOf(reflect.ValueOf(cfg), nil))
}

func hideBundleValues(policyFile []byte, inv admission.Inventory) {
	values := textOf(reflect.ValueOf(inv), nil)
	var doc yaml.Node
	if yaml.Unmarshal(policyFile, &doc) == nil { // a file that does not parse is refused without its text
		values = textOf(reflect.ValueOf(doc.Content), values)
	}
	lineValues.Add(values)
}

// textOf is every string v's exported fields, elements and keys hold. An
// interface or a function is not followed, nor a YAML alias, which is not a
// field of its own text.
func textOf(v reflect.Value, out []string) []string {
	switch v.Kind() {
	case reflect.String:
		return append(out, v.String())
	case reflect.Pointer:
		if !v.IsNil() {
			return textOf(v.Elem(), out)
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return out
		}
		for i := range v.Len() {
			out = textOf(v.Index(i), out)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			out = textOf(it.Value(), textOf(it.Key(), out))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() && f.Name != "Alias" {
				out = textOf(v.Field(i), out)
			}
		}
	}
	return out
}

// namesHidden is an Emitter that hides a secret pasted into a device's name
// or platform, or into what an inventory change says of them, in every record:
// one device has one name in the whole log.
type namesHidden struct{ decision.Sink }

func (n namesHidden) Emit(r decision.Record)        { n.Sink.Emit(hideNames(r)) }
func (n namesHidden) Write(r decision.Record) error { return n.Sink.Write(hideNames(r)) }

func hideNames(r decision.Record) decision.Record {
	if r.Device != nil {
		d := *r.Device
		d.Name, d.Platform = platform.HideSecrets(d.Name), platform.HideSecrets(d.Platform)
		r.Device = &d
	}
	if r.Change != nil {
		c := *r.Change
		c.From, c.To = platform.HideSecrets(c.From), platform.HideSecrets(c.To)
		c.Scope = platform.HideSecrets(c.Scope) // c.Address is written from a parsed address
		r.Change = &c
	}
	return r
}
