package config

import (
	"fmt"
	"strings"
	"time"
	"unicode"
)

// MaxShowUnknown is how far ahead decision_log.show_unknown_usernames_until
// may be.
const MaxShowUnknown = 24 * time.Hour

type decisionLogYAML struct {
	LocalUsernames []string `yaml:"local_usernames"`
	// A string, so that a wrong time is refused with the form it needs.
	ShowUnknownUntil string `yaml:"show_unknown_usernames_until"`
}

// DecisionLog is which usernames port49d may write to the decision log (spec
// §5.7), read at start and again at every SIGHUP (DecisionLogOf).
type DecisionLog struct {
	// LocalUsernames are the devices' own accounts, such as break-glass.
	LocalUsernames []string
	// ShowUnknownUntil is until when a name port49d does not know is written
	// all the same. Zero or past is off.
	ShowUnknownUntil time.Time
}

// DecisionLogOf reads decision_log from a port49d.yaml's bytes, with Load's
// checks: what port49d re-reads at SIGHUP. It resolves no secret and decodes
// as strictly as Load.
func DecisionLogOf(raw []byte, now time.Time) (DecisionLog, error) {
	var f fileConfig
	if err := decodeFile(raw, &f); err != nil {
		return DecisionLog{}, fmt.Errorf("config: %w", err)
	}
	return decisionLog(f.DecisionLog, now)
}

func decisionLog(y *decisionLogYAML, now time.Time) (DecisionLog, error) {
	if y == nil {
		return DecisionLog{}, nil
	}
	for i, name := range y.LocalUsernames {
		// The value is not repeated: somebody may have put a password here.
		if name == "" || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return DecisionLog{}, fmt.Errorf("config: decision_log.local_usernames: entry %d is empty or has a space in it. "+
				"Give one account name per entry", i+1)
		}
	}
	d := DecisionLog{LocalUsernames: y.LocalUsernames}
	if y.ShowUnknownUntil == "" {
		return d, nil
	}
	until, err := time.Parse(time.RFC3339, y.ShowUnknownUntil)
	if err != nil {
		return DecisionLog{}, fmt.Errorf("config: decision_log.show_unknown_usernames_until is not a time port49d can read. "+
			"Write it as %s", now.UTC().Add(time.Hour).Format(time.RFC3339))
	}
	if until.Sub(now) > MaxShowUnknown {
		return DecisionLog{}, fmt.Errorf("config: decision_log.show_unknown_usernames_until is more than 24 hours ahead. Until then "+
			"a password typed as a username is readable in the decision log, so give a time before %s",
			now.UTC().Add(MaxShowUnknown).Format(time.RFC3339))
	}
	d.ShowUnknownUntil = until
	return d, nil
}
