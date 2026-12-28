package kind

import (
	"fmt"
	"regexp"
	"strings"
)

// SmokeGroup is the cells of TestKindSmoke that run together on one cluster. CI runs one job per
// group (.github/workflows/kind.yml, `make kind-smoke KIND_GROUP=<name>`); `make kind-smoke` with no
// group runs every cell, in the order smoke_test.go lists them, on one cluster.
//
// Every cell needs only what bringUp and issuerAndPods leave: the chart on its etcd, both pod kinds
// Ready, one issuing CA (a Secret) on every broker. No cell reads what an earlier cell made. What a cell leaves
// behind, and what that asks of the cells after it in the same group:
//
//	rotate            adds device key version 2 and names it in the policy ConfigMaps. Later cells do not use it.
//	policy_edit       puts the policy file and the release back as it found them.
//	revoke            revokes one person; no other cell uses that person.
//	inventory         leaves the policy file with the fleet's key group and a restored release. The two stop cells
//	                  ran after it before the groups existed, and still do.
//	stop_port49d*     put the replicas and the autoscaler setting back.
//	eso_*             the group eso has its own cluster whose Secrets, all of them, come from the shipped External
//	                  Secrets examples (eso.go). The run of every cell on one cluster leaves it out, because that
//	                  cluster's Secrets are made by hand.
//	issuer_*          the group issuer has its own cluster: rotate and forget change the CA. issuer_forget leaves a new CA
//	                  and the brokers on it, so it is the last cell of its group.
//	device_key        leaves the policy with the key version 2 alone and the Secret port49-device-keys without the first key, so it is the last cell of
//	                  its group.
//	broker_another_ca
//	                  the page's "From another CA" with Helm, on a cluster of its own: it puts the new CA in the Secret and takes it out again.
//	etcd_renew, etcd_ca
//	                  the pages' renewal and replacement of etcd's certificates, each on a cluster of its own (the waits of kubelet and the restarts make each
//	                  about 15 and 25 minutes of cell time); etcd_ca leaves the new PKI in the stack's folder.
//	sealing_key, eso_sealing_key
//	                  leave the sealing key at e2 and the old file out of the Secret, so it must be the last
//	                  cell of its group (GroupProblems checks that).
//
// The check in groups_test.go fails a cell that is in no group or in two, and tests/ci fails a
// workflow whose jobs are not these groups.
type SmokeGroup struct {
	Name  string
	Cells []string
}

// SmokeGroups are in the order of the matrix in .github/workflows/kind.yml; the time they take differs.
// Estimates, from one CI log, in seconds of cell time (bring-up, the image build and the tools are about
// 400 more in every job): core ~560, policy ~515 (+~150 with broker_certificate, unmeasured), inventory ~645; eso is new and unmeasured: bring-up with the operator, the login, one service start.
var SmokeGroups = []SmokeGroup{
	{"core", []string{"login", "restart", "rotate", "revoke", "backups", "workload_cronjob", "fsgroup_generations", "sealing_key"}},
	{"policy", []string{"policy_edit", "subpath", "broker_certificate", "device_key"}},
	{"inventory", []string{"inventory", "stop_port49d", "stop_port49d_autoscaling"}},
	{"issuer", []string{"issuer_scale", "issuer_rotate", "issuer_page", "issuer_wrong_secret", "issuer_forget"}},
	{"broker_ca", []string{"broker_another_ca"}},
	{"etcd_renew", []string{"etcd_renew"}},
	{"etcd_ca", []string{"etcd_ca"}},
	{"eso", []string{"eso_login", "eso_inventory", "eso_broker_certificate", "eso_encryption_key", "eso_issuing_ca", "eso_device_key", "eso_sealing_key"}},
}

// smokeGroupCells is the set of cells KIND_GROUP selects: nil, for every cell, when it is empty.
func smokeGroupCells(group string) (map[string]bool, error) {
	if group == "" {
		return nil, nil
	}
	var known []string
	for _, g := range SmokeGroups {
		if g.Name == group {
			only := map[string]bool{}
			for _, c := range g.Cells {
				only[c] = true
			}
			return only, nil
		}
		known = append(known, g.Name)
	}
	return nil, fmt.Errorf("KIND_GROUP=%q is not a group of the kind smoke; the groups are %s", group, strings.Join(known, ", "))
}

// cellGrouped is nil when cell is in one of groups. TestKindSmoke asks it of every cell it reaches, with
// or without KIND_GROUP, so a cell the text check could not see (a name in a variable, a call over several
// lines) fails the run instead of being left out of every group while CI stays green.
func cellGrouped(cell string, groups []SmokeGroup) error {
	for _, g := range groups {
		for _, c := range g.Cells {
			if c == cell {
				return nil
			}
		}
	}
	return fmt.Errorf("cell %s is in no group (tests/kind/groups.go), so no CI job would run it", cell)
}

var cellCall = regexp.MustCompile(`(?m)^\s*cell\(t, "([a-z0-9_]+)"`)

// SmokeCellNames is the cells TestKindSmoke runs, in its order, read from the text of smoke_test.go.
func SmokeCellNames(src string) []string {
	var out []string
	for _, m := range cellCall.FindAllStringSubmatch(src, -1) {
		out = append(out, m[1])
	}
	return out
}

// GroupProblems is every way the groups fail to run each of cells once, in order.
func GroupProblems(cells []string, groups []SmokeGroup) []string {
	var p []string
	add := func(format string, a ...any) { p = append(p, fmt.Sprintf(format, a...)) }
	index := map[string]int{}
	listed := map[string]int{}
	for i, c := range cells {
		listed[c]++
		index[c] = i
	}
	for _, c := range cells {
		if n := listed[c]; n > 1 {
			add("cell %s is listed %d times in smoke_test.go", c, n)
			listed[c] = 0 // said once
		}
	}
	seen := map[string]int{}
	names := map[string]bool{}
	for _, g := range groups {
		if names[g.Name] {
			add("group %s is listed twice", g.Name)
		}
		names[g.Name] = true
		if len(g.Cells) == 0 {
			add("group %s has no cells, so its job would run nothing and pass", g.Name)
		}
		prev := ""
		for i, c := range g.Cells {
			seen[c]++
			at, ok := index[c]
			if !ok {
				add("group %s names cell %s, which smoke_test.go does not run", g.Name, c)
				continue
			}
			if prev != "" && index[prev] > at {
				add("group %s runs %s before %s: the cells keep the order smoke_test.go has", g.Name, prev, c)
			}
			prev = c
			if strings.HasSuffix(c, "sealing_key") && i != len(g.Cells)-1 {
				add("group %s: "+c+" must be the last cell, it leaves the release on its second sealing key", g.Name)
			}
		}
	}
	for _, c := range cells {
		switch n := seen[c]; {
		case n == 0:
			add("cell %s is in no group, so no CI job would run it", c)
		case n > 1:
			add("cell %s is in %d groups, so it would run more than once", c, n)
		}
	}
	return p
}
