package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/blanketfish/port49/internal/platform"
)

// SessionWarning is session.ceiling_warning and session.ceiling_warning_platforms (spec §5.6): port49d adds a warning to
// a permit on these platforms when the session ends within Within.
type SessionWarning struct {
	Within    time.Duration
	Platforms []string
}

// longestSessionWarning bounds the warning where port49d.yaml was not read: session.ceiling_warning is at most a day.
var longestSessionWarning = len(platform.SessionWarning(24 * time.Hour))

// sessionWarningBytes is the most the session warning adds to a login reply on a platform, for someone whose roles set
// age, and whether port49d.yaml was read to know it. A session with no end carries none, and one that ends sooner than
// Within never has more than its own length left.
func (p *Policy) sessionWarningBytes(name string, age SessionAge) (n int, known bool) {
	w := p.env.SessionWarning
	switch {
	case age.Never:
		return 0, true
	case w == nil:
		return longestSessionWarning, false
	case w.Within <= 0 || !platform.CeilingWarning(name, w.Platforms):
		return 0, true
	case age.Least > 0:
		return len(platform.SessionWarning(min(w.Within, age.Least))), true
	}
	return len(platform.SessionWarning(w.Within)), true
}

// SessionWarningNotice says that port49d.yaml makes the login replies of Junos devices longer for a warning that Junos
// did not show (L34); "" where it does not, or was not read.
func (p *Policy) SessionWarningNotice() string {
	w := p.env.SessionWarning
	if w == nil || w.Within <= 0 {
		return ""
	}
	var on []string
	for _, d := range p.env.Devices {
		if name := platform.Name(d.Platform); p.dialect(d.Platform).Projected() && platform.CeilingWarning(d.Platform, w.Platforms) &&
			!slices.Contains(on, name) {
			on = append(on, name)
		}
	}
	if len(on) == 0 {
		return ""
	}
	slices.Sort(on)
	names := strings.Join(on, " and ")
	return fmt.Sprintf("session.ceiling_warning_platforms in your port49d.yaml lists %s. In a login shortly before the session "+
		"ends, that makes the reply up to %d bytes longer. Junos did not show this warning in our tests, so you lose nothing "+
		"if you take %s off the list", names, len(platform.SessionWarning(w.Within)), names)
}
