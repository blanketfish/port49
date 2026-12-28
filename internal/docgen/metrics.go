package docgen

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"gopkg.in/yaml.v3"

	"github.com/blanketfish/port49/internal/daemon/metrics"
	"github.com/blanketfish/port49/internal/inventory"
)

const (
	metricsPage = "docs/site/reference/metrics.md"
	// metricsDesc is the short text of the metrics whose first sentence is not enough.
	metricsDesc = "internal/docgen/descriptions/metrics.yaml"
)

// Metric is one series name port49 registers: its kind, its help text and its label names.
type Metric struct {
	Name, Kind, Help string
	Labels           []string
}

// Alert is one shipped alert rule.
type Alert struct{ Name, Severity, For, Expr, Summary string }

// recorder is a prometheus.Registerer that reads each collector's descriptors and never collects, so a vector
// with no child still counts.
type recorder struct {
	byName map[string]*Metric
	err    error
}

// descString is the form of Desc.String; the Desc exports no name, help or labels.
var descString = regexp.MustCompile(`^Desc\{fqName: ("(?:[^"\\]|\\.)*"), help: ("(?:[^"\\]|\\.)*"), constLabels: \{([^}]*)\}, variableLabels: \{([^}]*)\}\}$`)

var constLabelName = regexp.MustCompile(`(?:^|,)\s*([A-Za-z_][A-Za-z0-9_]*)=`)

func (r *recorder) Register(c prometheus.Collector) error {
	ch := make(chan *prometheus.Desc, 16)
	go func() { c.Describe(ch); close(ch) }()
	kind := kindOf(c)
	for d := range ch {
		m := descString.FindStringSubmatch(d.String())
		if m == nil {
			return fmt.Errorf("unrecognized Desc form %q", d.String())
		}
		name, err := strconv.Unquote(m[1])
		if err != nil {
			return err
		}
		help, err := strconv.Unquote(m[2])
		if err != nil {
			return err
		}
		var labels []string
		for _, l := range constLabelName.FindAllStringSubmatch(m[3], -1) {
			labels = append(labels, l[1])
		}
		for _, l := range strings.Split(m[4], ",") {
			if l = strings.TrimSpace(l); l != "" {
				labels = append(labels, l)
			}
		}
		have, ok := r.byName[name]
		if !ok {
			r.byName[name] = &Metric{Name: name, Kind: kind, Help: help, Labels: labels}
			continue
		}
		// Several collectors can share a name by const label (devices by transport): one metric, all labels.
		for _, l := range labels {
			if !contains(have.Labels, l) {
				have.Labels = append(have.Labels, l)
			}
		}
	}
	return nil
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// kindOf names the metric type of a collector. A collector that describes many series of its own (the
// process collector) is "collector".
func kindOf(c prometheus.Collector) string {
	// Gauge comes before Counter: a Gauge has every method of a Counter, so it would match the Counter case.
	// GaugeFunc and CounterFunc are one interface (Metric and Collector), which every other metric also
	// satisfies, so it comes last: port49 registers only gauge functions, and a plain Collector is not a Metric.
	switch c.(type) {
	case *prometheus.GaugeVec, prometheus.Gauge:
		return "gauge"
	case *prometheus.CounterVec, prometheus.Counter:
		return "counter"
	case *prometheus.HistogramVec, prometheus.Histogram:
		return "histogram"
	case *prometheus.SummaryVec, prometheus.Summary:
		return "summary"
	case prometheus.GaugeFunc:
		return "gauge"
	}
	return "collector"
}

func (r *recorder) MustRegister(cs ...prometheus.Collector) {
	for _, c := range cs {
		if err := r.Register(c); err != nil {
			panic(err)
		}
	}
}

func (r *recorder) Unregister(prometheus.Collector) bool { return true }

// Metrics is every series port49 registers, sorted by name: both constructors run against a recording
// Registerer.
func Metrics() (out []Metric, err error) {
	r := &recorder{byName: map[string]*Metric{}}
	defer func() {
		if p := recover(); p != nil {
			out, err = nil, fmt.Errorf("recording the registered metrics: %v", p)
		}
	}()
	metrics.New(r)
	inventory.NewMetrics(r)
	for _, m := range r.byName {
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if err := applyKindOverrides(out, kindOverrides); err != nil {
		return nil, err
	}
	return out, nil
}

// kindOverrides names the series a custom collector emits whose type the Describe pass cannot see. The key
// collector emits both as GaugeValue, but it emits nothing before WatchKeys runs, so no Collect pass finds it.
var kindOverrides = map[string]string{
	"port49_key_version_devices":    "gauge",
	"port49_key_retirement_seconds": "gauge",
}

// applyKindOverrides sets the kind of each overridden metric. It fails on an override that names a metric that
// is not registered, or whose kind the recorder now finds: the override is stale and must go.
func applyKindOverrides(ms []Metric, overrides map[string]string) error {
	idx := map[string]int{}
	for i, m := range ms {
		idx[m.Name] = i
	}
	var problems []string
	for name, kind := range overrides {
		i, ok := idx[name]
		switch {
		case !ok:
			problems = append(problems, name+" is not registered")
		case ms[i].Kind != "collector":
			problems = append(problems, fmt.Sprintf("%s is found as a %s", name, ms[i].Kind))
		default:
			ms[i].Kind = kind
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("stale kind override: %s", strings.Join(problems, "; "))
	}
	return nil
}

// Alerts reads the alert rules of a Prometheus rules file, in file order.
func Alerts(rules []byte) ([]Alert, error) {
	var f struct {
		Groups []struct {
			Rules []struct {
				Alert       string            `yaml:"alert"`
				Expr        string            `yaml:"expr"`
				For         string            `yaml:"for"`
				Labels      map[string]string `yaml:"labels"`
				Annotations map[string]string `yaml:"annotations"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(rules, &f); err != nil {
		return nil, err
	}
	var out []Alert
	for _, g := range f.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" {
				continue
			}
			out = append(out, Alert{Name: r.Alert, Severity: r.Labels["severity"], For: r.For, Expr: r.Expr,
				Summary: r.Annotations["summary"]})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the rules file holds no alerts")
	}
	return out, nil
}

// alertsOn lists the alerts whose expression names m: the series itself, or for a histogram or summary
// its _bucket, _sum or _count series.
func alertsOn(m Metric, as []Alert) []string {
	if m.Name == "" {
		return nil
	}
	names := []string{regexp.QuoteMeta(m.Name)}
	if m.Kind == "histogram" || m.Kind == "summary" {
		names = append(names, regexp.QuoteMeta(m.Name)+"_(?:bucket|sum|count)")
	}
	re := regexp.MustCompile(`\b(?:` + strings.Join(names, "|") + `)\b`)
	var out []string
	for _, a := range as {
		if re.MatchString(a.Expr) {
			out = append(out, fmt.Sprintf("[%s](alerts.md#%s)", a.Name, a.Name))
		}
	}
	return out
}

// metricFamilies is the page's sections, in order, each with the starts of the names it holds after "port49_". The
// longest start that fits decides.
var metricFamilies = []struct {
	Title  string
	Starts []string
}{
	{"Connections and requests", []string{"connection", "connections", "request", "requests", "authentication", "unvalidated"}},
	{"Decisions and sessions", []string{"decisions", "session", "blob", "ceiling", "context", "contexts", "revocations", "policy", "per_login_mfa",
		"admin"}},
	{"Tokens and the broker", []string{"token", "tokens", "broker", "certificates_issued", "issue_touch", "workload"}},
	{"Devices and inventory", []string{"devices", "inventory", "connection_changes", "start_took"}},
	{"TACACS+ keys and encryption", []string{"key", "crypt", "issuing"}},
	{"Stores", []string{"store", "ledger", "redemption"}},
	{"Identity provider, directory and passwords", []string{"oidc", "directory", "sign"}},
	{"TLS and certificate checks", []string{"tls", "cert", "crl", "changed", "trusted"}},
	{"Accounting and the decision log", []string{"accounting", "decision_log"}},
}

// familyOf is the index in metricFamilies of the metric name, or -1.
func familyOf(name string) int {
	rest := strings.TrimPrefix(name, "port49_")
	best, long := -1, 0
	for i, f := range metricFamilies {
		for _, s := range f.Starts {
			if strings.HasPrefix(rest, s+"_") || rest == s {
				if len(s) > long {
					best, long = i, len(s)
				}
			}
		}
	}
	return best
}

// MetricsPage is the reference page for the metrics in its two forms: one section per family, one row per series. The
// page for people has the first sentence of a metric's help, or desc's text for it. The process collector's process_*
// series are one line. It fails on a metric in no family and on a text for no metric.
func MetricsPage(ms []Metric, as []Alert, desc map[string]Text) (Renders, error) {
	groups := map[int][]Metric{}
	process := false
	var processStart Metric
	var problems []string
	known := map[string]bool{}
	for _, m := range ms {
		known[m.Name] = true
		if strings.HasPrefix(m.Name, "process_") {
			process = true
			if m.Name == "process_start_time_seconds" {
				processStart = m
			}
			continue
		}
		f := familyOf(m.Name)
		if f < 0 {
			problems = append(problems, m.Name+" is in no family of metricFamilies")
		}
		groups[f] = append(groups[f], m)
	}
	for k := range desc {
		if !known[k] {
			problems = append(problems, "no metric for description "+k)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return Renders{}, fmt.Errorf("metrics: %s", strings.Join(problems, "; "))
	}

	const what = "Every metric port49 exports, with its type, labels and meaning."
	var people, agents strings.Builder
	fmt.Fprintf(&people, "---\ntitle: Metrics\ndescription: %s\n---\n\n%s\n\n# Metrics\n\n"+
		"port49d, the broker and the inventory service answer with these on `/metrics`. [Turn on monitoring](../install/monitoring.md) "+
		"says how to collect them. No metric names a device: look that up in the [decision log](decision-log.md).\n\n"+
		"Some rows mention the broker that runs the store's upkeep. One broker at a time does that work, and "+
		"`port49_store_keyspace_held` is 1 on it. The value of each label is in the [complete entries](%s).\n",
		jsonString(what), Header, fullLink(metricsPage))
	agents.WriteString(agentsHead("Metrics", metricsPage, what,
		"Every metric port49d, port49-broker and port49-inventory export on `/metrics`. The last column "+
			"links each shipped [alert](alerts.md) that uses the metric. No metric has a label that names a device.\n\n"+
			"Some rows mention the broker that runs the store's upkeep. One broker at a time does this work: it "+
			"removes expired records, applies policy changes and revocations to open sessions, and looks people up "+
			"in the directory again on a schedule. If it stops, another broker takes over. "+
			"`port49_store_keyspace_held` shows which one it is."))
	for i, f := range metricFamilies {
		if len(groups[i]) == 0 {
			continue
		}
		for _, b := range []*strings.Builder{&people, &agents} {
			fmt.Fprintf(b, "\n## %s\n\n| Metric | Type | Labels | Meaning | Alerts |\n|---|---|---|---|---|\n", f.Title)
		}
		for _, m := range groups[i] {
			labels := ""
			if len(m.Labels) > 0 {
				labels = "`" + strings.Join(m.Labels, "`, `") + "`"
			}
			row := func(b *strings.Builder, text string) {
				fmt.Fprintf(b, "| <a id=\"%s\"></a>`%s` | %s | %s | %s | %s |\n", m.Name, m.Name, m.Kind, labels, cell(text),
					strings.Join(alertsOn(m, as), ", "))
			}
			short := desc[m.Name].Full
			if short == "" {
				if s := sentences(oneLine(m.Help)); len(s) > 0 {
					short = s[0]
				}
			}
			row(&people, short)
			row(&agents, m.Help)
		}
	}
	if process {
		var b strings.Builder
		b.WriteString("\n## Process\n\nThe standard Prometheus process collector adds the `process_*` series " +
			"(CPU time, open file descriptors, memory, start time).")
		if links := alertsOn(processStart, as); len(links) > 0 {
			fmt.Fprintf(&b, " These alerts use `process_start_time_seconds` to allow for a process that has "+
				"just started: %s.", joinAnd(links))
		}
		b.WriteString("\n")
		people.WriteString(b.String())
		agents.WriteString(b.String())
	}
	return Renders{People: people.String(), Agents: agents.String()}, nil
}

// joinAnd is items as prose: "a", "a and b", "a, b and c".
func joinAnd(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}
