package port49d

import (
	"errors"
	"fmt"
	"io"
	"strings"

	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// endpointVersions asks the members their versions; a variable so a test can
// stand an old member in.
var endpointVersions = (*etcdstore.Store).EndpointVersions

// whyFloor is why an older etcd is refused: its watch can report progress past an event it has not sent
// (etcd #15220), which the feed fence relies on never happening.
const whyFloor = "an older etcd can tell port49 it is up to date before sending every change, so a revoked session " +
	"could be let back in"

// checkFloor judges the versions a start read (decision 53 ruling 9): a member
// below the floor is a store fault, every member at or above it is said in
// one line, and one that did not answer is said and left unchecked until
// the next start, never waited for. What a member answered is its own text:
// a version is printed only once it parses, and an error from the probe is
// said by kind, never quoted.
func checkFloor(vs []etcdstore.EndpointVersion, what string, out io.Writer, proc string) error {
	var ok []string
	for _, v := range vs {
		switch {
		case v.Err != nil:
			why := "did not answer"
			if errors.Is(v.Err, etcdstore.ErrRefused) {
				why = "refused this identity's request"
			}
			fmt.Fprintf(out, "%s: %s: etcd at %s %s for its version; it is unchecked against the floor (%s) until "+
				"the next start\n", proc, what, v.Endpoint, why, etcdstore.VersionFloor)
		case !etcdstore.ReadableVersion(v.Version):
			return fmt.Errorf("%s: etcd at %s did not report a version port49 can read, and it needs %s: "+
				"%s; run `etcd --version` on that member", what, v.Endpoint, etcdstore.VersionFloor, whyFloor)
		case etcdstore.BelowFloor(v.Version):
			note := ""
			if strings.Contains(v.Version, "-") {
				note = " (a pre-release is older than its release, and may lack the fix)"
			}
			return fmt.Errorf("%s: etcd at %s is version %s, below the floor port49 needs (%s)%s: %s; "+
				"upgrade that member", what, v.Endpoint, v.Version, etcdstore.VersionFloor, note, whyFloor)
		default:
			ok = append(ok, v.Endpoint+" "+v.Version)
		}
	}
	if len(ok) > 0 {
		fmt.Fprintf(out, "%s: %s: etcd %s, at or above the floor (%s)\n", proc, what, strings.Join(ok, ", "),
			etcdstore.VersionFloor)
	}
	return nil
}
