package port49d

import (
	"fmt"
	"io"
	"strings"

	etcdstore "github.com/blanketfish/port49/internal/store/etcd"
)

// etcdDefaultQuota is the size limit etcd uses when quota-backend-bytes is not set: 2 GiB.
const etcdDefaultQuota = int64(2) << 30

// whyFull is what a full etcd does to port49, said once on each warning.
const whyFull = "At the limit etcd refuses every write, and then no login by token works."

// sayEtcdSize says, from the answers a start already has, when etcd's size limit is its 2 GiB default or its
// database uses more than 80% of its limit (spec §12, "Warnings at a start"). One line for each cause, naming
// the members. A member that did not answer, or reports a negative limit (quotas off), is left out. One that reports
// a size and no limit (before etcd 3.6) is judged by its size against the 2 GiB default and said as what it holds,
// so the line never states a limit it cannot see. Nothing here waits, and nothing here stops a start.
func sayEtcdSize(vs []etcdstore.EndpointVersion, what string, out io.Writer, proc string) {
	var onDefault, nearFull, oldFull []string
	for _, v := range vs {
		if v.Err != nil {
			continue
		}
		if v.Quota < 0 {
			// A member with quotas switched off reports a negative limit: nothing to warn about.
			continue
		}
		if v.Quota == 0 {
			// Before etcd 3.6 a member reports its size and no limit. Say only what is seen: its size against
			// the default it most likely has.
			if v.DBSize*100 > etcdDefaultQuota*80 {
				oldFull = append(oldFull, fmt.Sprintf("%s holds %s", v.Endpoint, gibText(v.DBSize)))
			}
			continue
		}
		if v.Quota == etcdDefaultQuota {
			onDefault = append(onDefault, v.Endpoint)
		}
		if v.DBSize*100 > v.Quota*80 {
			nearFull = append(nearFull, fmt.Sprintf("%s (%d%%)", v.Endpoint, v.DBSize*100/v.Quota))
		}
	}
	if len(onDefault) > 0 {
		fmt.Fprintf(out, "%s: %s: etcd at %s has a 2 GiB size limit, etcd's default. %s Set quota-backend-bytes "+
			"on every member (the shipped examples use 8 GiB), turn on auto-compaction (auto-compaction-mode and "+
			"auto-compaction-retention), and compact and defragment (steps: %s#etcd-make-room)\n", proc, what, strings.Join(onDefault, ", "), whyFull, storesPage)
	}
	if len(nearFull) > 0 {
		fmt.Fprintf(out, "%s: %s: etcd at %s uses more than 80%% of its size limit. %s Turn on auto-compaction "+
			"(auto-compaction-mode and auto-compaction-retention), compact and defragment now (steps: %s#etcd-make-room), and raise quota-backend-bytes if the data is that big\n", proc, what,
			strings.Join(nearFull, ", "), whyFull, storesPage)
	}
	if len(oldFull) > 0 {
		fmt.Fprintf(out, "%s: %s: etcd at %s, more than 80%% of etcd's 2 GiB default size limit. This etcd version does "+
			"not report its own limit, so port49 cannot tell how full it is. Check --quota-backend-bytes on "+
			"the member: if the database is under 80%% of that limit, there is nothing to do. If not, %s Set it on every member (the "+
			"shipped examples use 8 GiB), turn on auto-compaction (auto-compaction-mode and auto-compaction-retention), "+
			"then compact and defragment (steps: %s#etcd-make-room)\n", proc, what, strings.Join(oldFull, ", "), strings.ToLower(whyFull[:1])+whyFull[1:], storesPage)
	}
}

// gibText is n bytes in GiB to one decimal.
func gibText(n int64) string { return fmt.Sprintf("%.1f GiB", float64(n)/float64(int64(1)<<30)) }
