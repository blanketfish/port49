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
// the members. A member that did not answer, or an older one that reports no limit, is left out, so the line
// never guesses: it only says what a member reported. Nothing here waits, and nothing here stops a start.
func sayEtcdSize(vs []etcdstore.EndpointVersion, what string, out io.Writer, proc string) {
	var onDefault, nearFull []string
	for _, v := range vs {
		if v.Err != nil || v.Quota <= 0 {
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
		fmt.Fprintf(out, "%s: %s: etcd at %s has its size limit at etcd's 2 GiB default. %s Set quota-backend-bytes "+
			"on every member (the shipped examples use 8 GiB), turn on auto-compaction, and compact and defragment "+
			"before the database nears the limit\n", proc, what, strings.Join(onDefault, ", "), whyFull)
	}
	if len(nearFull) > 0 {
		fmt.Fprintf(out, "%s: %s: etcd at %s uses more than 80%% of its size limit. %s Turn on auto-compaction, "+
			"compact and defragment now, and raise quota-backend-bytes if the data is that big\n", proc, what,
			strings.Join(nearFull, ", "), whyFull)
	}
}
