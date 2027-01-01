package agent

import (
	"strings"

	"github.com/blanketfish/port49/internal/broker/api"
	"github.com/blanketfish/port49/internal/printsafe"
)

// The broker's words cross a network and the agent passes them on, so the
// client makes them safe where it reads the agent's answer: a hostile or broken
// broker must not put an escape sequence or a forged line in front of a person.

const (
	identityLimit = 512
	textLimit     = 2000
)

func word(s string) string { return printsafe.Line(s, textLimit) }

// SafeText is a multi-line text with each line made safe, so it keeps its lines.
func SafeText(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = printsafe.Line(l, textLimit)
	}
	return strings.Join(lines, "\n")
}

func (b *refusalBody) clean() {
	b.Error, b.Detail = word(b.Error), word(b.Detail)
	if b.Revoked != nil {
		r := *b.Revoked
		r.Subject, r.Serial, r.List = word(r.Subject), word(r.Serial), word(r.List)
		b.Revoked = &r
	}
	if b.Unchecked != nil {
		u := word(*b.Unchecked)
		b.Unchecked = &u
	}
}

func cleanAPIError(e *api.Error) { e.Error, e.Detail = word(e.Error), word(e.Detail) }

// cleanItem makes the words of a mint answer safe. The tokens are left as they
// are: they are the answer. So are the address and username, which a command
// refuses whole when ssh cannot be given them; making them printable would
// hand ssh another user name.
func cleanItem(it *api.MintItem) {
	it.Device, it.Verdict, it.Reason = word(it.Device), word(it.Verdict), word(it.Reason)
	it.Platform = word(it.Platform)
	it.ExpiresAt, it.SessionExpiresAt = word(it.ExpiresAt), word(it.SessionExpiresAt)
	it.Error, it.Detail = word(it.Error), word(it.Detail)
}

func cleanExplain(r *api.ExplainResponse) {
	r.Principal, r.Subject, r.Device, r.Platform = word(r.Principal), word(r.Subject), word(r.Device), word(r.Platform)
	r.Verdict, r.Reason, r.MintError = word(r.Verdict), word(r.Reason), word(r.MintError)
	r.Text = SafeText(r.Text)
}

func cleanSessions(in []api.RefreshedSession) {
	for i := range in {
		in[i].Device, in[i].Username = word(in[i].Device), word(in[i].Username)
		in[i].Outcome, in[i].SessionExpires = word(in[i].Outcome), word(in[i].SessionExpires)
	}
}

func cleanRefresh(r *api.RefreshResponse) {
	r.AuthTime, r.SessionEndsAt = word(r.AuthTime), word(r.SessionEndsAt)
	cleanSessions(r.Sessions)
}

// SafeIdentity is id with every string the broker sent made printable, the
// slices copied so id is untouched.
func SafeIdentity(id api.Identity) api.Identity {
	safe := func(s string) string { return printsafe.Line(s, identityLimit) }
	each := func(in []string) []string {
		if in == nil {
			return nil
		}
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = safe(s)
		}
		return out
	}
	id.Principal, id.Method, id.Fingerprint = safe(id.Principal), safe(id.Method), safe(id.Fingerprint)
	id.Subject, id.Username = safe(id.Subject), safe(id.Username)
	id.VerifiedAt, id.Source = safe(id.VerifiedAt), safe(id.Source)
	id.AuthTime, id.ConnectionEndsAt = safe(id.AuthTime), safe(id.ConnectionEndsAt)
	id.Subjects, id.GroupDNs, id.Groups, id.API = each(id.Subjects), each(id.GroupDNs), each(id.Groups), each(id.API)
	grants := make([]api.IdentityGrant, len(id.Grants))
	for i, g := range id.Grants {
		grants[i] = api.IdentityGrant{Scope: safe(g.Scope), Roles: each(g.Roles), MaxPrivilege: safe(g.MaxPrivilege),
			Expires: safe(g.Expires)}
	}
	id.Grants = grants
	if id.OIDC != nil {
		o := *id.OIDC
		o.Issuer, o.Sub, o.Sid, o.ACR, o.AMR = safe(o.Issuer), safe(o.Sub), safe(o.Sid), safe(o.ACR), each(o.AMR)
		id.OIDC = &o
	}
	return id
}
