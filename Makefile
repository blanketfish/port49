.PHONY: requirements-release yubico-roots-check yubico-roots-update docs docs-build docs-serve qual qual-vet qual-update qual-fleet qualified-platforms test test-rest race-rest test-shard race-shard test-root test-python test-race test-hw lab-unit lab-l62-up vet fuzz lab lab-regress lab-qualify lab-directory lab-regions lab-load lab-l50 lab-l67 lab-l80 lab-l84 lab-l84-systemd lab-l84-host lab-l67-windows lab-oidc lab-oidc-l55 lab-mfa-idp lab-oidc-agent lab-workload lab-oxidized lab-l110 lab-ssh lab-ansible lab-k8s build build-client l86-build check-static check-darwin evidence image image-check compose-smoke leaks leaks-staged hooks packages packages-check release-packages helm-test alerts-check kind-smoke kind-smoke-red kind-enrollments systemd-smoke smoke-keyhost lab-l82 lab-l83 lab-l85 lab-l39 lab-l89 lab-l87 lab-l88 lab-l88-comments lab-l90 lab-l93 lab-l95 lab-l96 lab-l97 lab-l98 lab-l98-stops lab-l98-backout lab-l102-console-lists lab-l100 lab-l100-console lab-l100-console-lines failure-matrix lab-l100-console-tls lab-l103 lab-l103-paste lab-l104 compose-keys

# The static build (plan 9c, ruling 22): CGO_ENABLED=0 and no tag, whatever the
# environment says, so these are the four static binaries the image carries.
STATIC_CMDS = port49d port49 port49-inventory port49-broker

# What every binary prints for --version: the nearest tag without its v (as goreleaser's
# {{.Version}} and the image's build argument give it), or the commit, marked -dirty when the tree
# has changes; dev outside a git checkout.
VERSION ?= $(patsubst v%,%,$(shell git describe --tags --always --dirty 2>/dev/null || echo dev))
VERSION_LDFLAGS = -ldflags "-X github.com/blanketfish/port49/internal/version.Version=$(VERSION)"

build:
	set -e; for c in $(STATIC_CMDS); do CGO_ENABLED=0 go build $(VERSION_LDFLAGS) -o bin/$$c ./cmd/$$c; done

# The client build: the PKCS#11 backend through purego, which links the
# system's dynamic loader. Written beside, never over, bin/port49.
build-client:
	CGO_ENABLED=0 go build $(VERSION_LDFLAGS) -tags hwkey_dlopen -o bin/port49-client ./cmd/port49

# L86's and L91's binaries, at the fixed paths tests/lab/L86-runbook.md and L91-runbook.md run: the
# client and the L86 and L91 cells as one compiled test binary, so what Ryan runs is this tree's.
# Nothing here touches a token.
l86-build:
	mkdir -p bin/l86
	CGO_ENABLED=0 go build -tags hwkey_dlopen -o bin/l86/port49 ./cmd/port49
	CGO_ENABLED=0 go test -tags hwkey_dlopen -c -o bin/l86/l60.test ./tests/lab/l60

# The Secure Enclave backend and the L63 spike, built and vetted for macOS
# without a Mac (decision 45 ruling 6): the client build of port49 and the
# spike for arm64 and amd64, CGO_ENABLED=0, then go vet over every package
# for darwin in both builds. Nothing here runs them; a Mac user does.
DARWIN_ARCHES = arm64 amd64

check-darwin:
	@set -e; for a in $(DARWIN_ARCHES); do \
	  echo "darwin/$$a"; \
	  CGO_ENABLED=0 GOOS=darwin GOARCH=$$a go build -tags hwkey_dlopen -o /dev/null ./cmd/port49; \
	  CGO_ENABLED=0 GOOS=darwin GOARCH=$$a go build -o /dev/null ./tests/spike/secureenclave; \
	  CGO_ENABLED=0 GOOS=darwin GOARCH=$$a go vet ./...; \
	  CGO_ENABLED=0 GOOS=darwin GOARCH=$$a go vet -tags hwkey_dlopen ./...; \
	done

# The static build (the image's, decision 45 ruling 22) must stay static: a
# purego import outside a hwkey_dlopen file would make it need a loader that
# distroless/static does not have.
#
# Every binary `build` makes is checked, not only cmd/port49: a leak through a
# shared package reaches whichever ones import it. It fails closed: a missing
# readelf is an error, and readelf's own status is read (a pipe would give
# grep's, which reads a missing readelf as "static").
# Known vulnerabilities in Go and in the packages port49 uses, in code that port49 calls. Fails when there is one; most are fixed by a newer
# version in go.mod. go.sum doesn't cover the tool, so its version is exact and Go checks it against the public checksum database.
GOVULNCHECK_VERSION := v1.11.0
.PHONY: vulncheck
vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./cmd/...
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -tags hwkey_dlopen ./cmd/port49

check-static:
	@set -e; \
	command -v readelf >/dev/null || { echo "check-static needs readelf (binutils); without it nothing is checked"; exit 1; }; \
	mkdir -p bin/static; \
	for c in $(STATIC_CMDS); do \
	  CGO_ENABLED=0 go build -o bin/static/$$c ./cmd/$$c; \
	  out=$$(readelf -l bin/static/$$c); \
	  if printf '%s\n' "$$out" | grep -q 'program interpreter'; then \
	    echo "bin/static/$$c is dynamically linked; the image cannot run it"; exit 1; fi; \
	done

# The packages the hwkey tag adds tests to.
HW_PACKAGES = ./internal/hwkey/... ./internal/clientkey/... ./internal/agent/... ./internal/workload/... ./cmd/port49/...

# Hardware-key tests against SoftHSM2, swtpm and libykcs11 (plan 9c; decision
# 42 ruling 13), built with CGO_ENABLED=0 and the client build's tag so
# purego runs as the client binary does. Needs softhsm2, swtpm, ykcs11 and a
# running pcscd; PORT49_TEST_HW_REQUIRED makes a missing one a failure, not a
# skip. No -run: the hwkey tag already selects the hardware tests, and a
# pattern would silently leave a new one out.
test-hw: check-static
	CGO_ENABLED=0 PORT49_TEST_HW_REQUIRED=1 go test -tags hwkey,hwkey_dlopen $(HW_PACKAGES) -count=1 -timeout 20m

# internal/port49d and internal/store/etcd mostly wait (for a timeout, a lease, an
# election), one test after the other: 23 and 8 minutes with the processor idle. So
# they run in parts side by side, each its own go test, beside every other package.
# testshard cuts them, as in CI, and its -check fails if a test is dropped or repeated.
# -k: a failure in one part does not hide another's.
# Each part prints when it is done; the make that macOS ships cannot, and mixes them.
PARALLEL = --no-print-directory -k -j $(if $(filter output-sync,$(.FEATURES)),--output-sync=target)
PORT49D_PARTS = 1 2 3 4 5 6 7 8
STORE_PARTS = 1 2 3 4
test: lab-unit test-python
	go run ./tests/ci/cmd/testshard -pkg ./internal/port49d -check -n $(words $(PORT49D_PARTS))
	go run ./tests/ci/cmd/testshard -pkg ./internal/store/etcd -check -n $(words $(STORE_PARTS))
	$(MAKE) $(PARALLEL) test-others \
	  $(PORT49D_PARTS:%=test-port49d-%) $(STORE_PARTS:%=test-store-%)

test-others:
	go test $$(go list -f '{{if and (ne .ImportPath "$(PORT49D_PKG)") (ne .ImportPath "$(STORE_PKG)")}}{{.ImportPath}}{{end}}' ./...) -count=1 -timeout 30m

$(PORT49D_PARTS:%=test-port49d-%): test-port49d-%:
	@$(MAKE) --no-print-directory test-shard SHARD_PKG=./internal/port49d SHARD=$*/$(words $(PORT49D_PARTS))

$(STORE_PARTS:%=test-store-%): test-store-%:
	@$(MAKE) --no-print-directory test-shard SHARD_PKG=./internal/store/etcd SHARD=$*/$(words $(STORE_PARTS))

# CI runs the suite in three kinds of job (.github/workflows/test.yml):
#   test-rest   everything but internal/port49d, plus the ACL and busybox tests
#               that must not skip;
#   test-shard  one third of internal/port49d, SHARD=i/n. tests/ci/cmd/testshard
#               builds the regex from `go test -list`, and fails when it lists
#               nothing or the shard is empty; a separate job checks that the
#               shards together hold every test;
#   test-root   the tests that skip unless run as root, which must pass, not skip.
# A skip in a must-pass test fails: tests/ci/cmd/mustpass reads go test -json.
PORT49D_PKG = github.com/blanketfish/port49/internal/port49d
STORE_PKG = github.com/blanketfish/port49/internal/store/etcd
# The package test-shard cuts; CI's shards are all internal/port49d's.
SHARD_PKG = ./internal/port49d
# The ACL tests, as a comma list like ROOT_TESTS: three need setfacl, the Xattr ones only an ACL-capable filesystem.
ACL_TEST = TestAnACLGrantingWriteIsRefused,TestAnACLGrantingAnotherUserReadIsRefused,TestTheSystemdCredentialShapeIsAccepted,TestAnACLXattrGrantingAnotherUserReadIsRefused,TestTheSystemdCredentialShapeXattrIsAccepted,TestAnACLXattrGrantingAnotherUserWriteOnTheDirIsRefused,TestTheSystemdDirectoryShapeXattrIsAccepted
# The tests that must pass, not skip, as a comma list: it is mustpass's -tests as it stands,
# and test-root turns it into the -run alternation below.
ROOT_TESTS = TestAKeyFileTheBrokerDidNotWriteIsRefused
# The secret filter's busybox engine skips where busybox is absent: CI installs it, and a skip fails.
FILTER_TEST = TestSecretFilterEngines/busybox
comma := ,
REST_PKGS = $$(go list -f '{{if ne .ImportPath "$(PORT49D_PKG)"}}{{.ImportPath}}{{end}}' ./...)
# RACE=-race runs a shard under the race detector (CI's race jobs, 4 shards).
RACE ?=

test-rest: lab-unit test-python
	go test $(REST_PKGS) -count=1 -timeout 30m
	go test -json ./internal/fence/ -run '^($(subst $(comma),|,$(ACL_TEST)))$$' -count=1 | go run ./tests/ci/cmd/mustpass -tests $(ACL_TEST)
	go test -json ./tests/qual/ -run '^TestSecretFilterEngines$$' -count=1 | go run ./tests/ci/cmd/mustpass -tests $(FILTER_TEST)

race-rest:
	go test -race $(REST_PKGS) -count=1 -timeout 30m

test-shard:
	@test -n "$(SHARD)" || { echo "usage: make test-shard SHARD=i/n"; exit 2; }
	@re=$$(go run ./tests/ci/cmd/testshard -pkg $(SHARD_PKG) -shard $(SHARD)) || exit 1; \
	  go test $(RACE) $(SHARD_PKG) -count=1 -timeout 30m -run "$$re"

race-shard:
	$(MAKE) test-shard RACE=-race SHARD=$(SHARD)

test-root:
	@test "$$(id -u)" = 0 || { echo "make test-root must run as root (sudo -E env \"PATH=\$$PATH\" make test-root)"; exit 1; }
	go test -json ./internal/port49d/ -run '^($(subst $(comma),|,$(ROOT_TESTS)))$$' -count=1 | go run ./tests/ci/cmd/mustpass -tests $(ROOT_TESTS)

# The Python library and the Ansible lookup (plan 9d), stdlib unittest. A
# missing python3 fails it: make test runs it (decision 46 ruling 14).
PYTHON ?= python3

test-python:
	@$(PYTHON) -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { \
	  echo "make test needs python3 3.10 or later (decision 46 ruling 14)"; exit 1; }
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest discover -s clients/python/tests -v
	@if [ -d clients/ansible/ansible_collections/port49/client/tests/unit ]; then \
	  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=clients/python/src:clients/ansible $(PYTHON) -m unittest discover \
	    -s clients/ansible/ansible_collections/port49/client/tests/unit -v; fi

# The race detector over the daemon's packages. On the memory store a split
# between a login's mark check and its write that never yields between the
# two is caught only here: without -race the race property has nothing to
# interleave (plan 7d, R1).
test-race:
	go test -race -timeout 30m ./internal/... -count=1

# The lab package's pure tests — the classifiers and row builders that read a
# device's output into a verdict, and the committed notes they must still
# read the same — live behind the `lab` tag with the harness they serve, so
# `go test ./...` never builds them. This runs each Test in a *_unit_test.go
# file, by anchored name, and nothing that brings a device up. Most of them wait for a
# fake router's console: 18 minutes one after the other, so they run in parts side by
# side. Part i holds every test whose line number leaves i-1 over, so none is left out.
LAB_UNIT_PARTS = 1 2 3 4 5 6 7 8

L62_UNIT_TESTS = $(shell grep -ho '^func Test[A-Za-z0-9_]*' tests/lab/l62/*_unit_test.go | sed 's/^func //' | paste -sd'|' -)

# Built once first: eight compiles at the same time need about 15 GB.
lab-unit:
	go test -tags lab ./tests/lab/ -run '^$$' -count=1
	$(MAKE) $(PARALLEL) lab-unit-l62 $(LAB_UNIT_PARTS:%=lab-unit-%)

$(LAB_UNIT_PARTS:%=lab-unit-%): lab-unit-%:
	@re=$$(grep -ho '^func Test[A-Za-z0-9_]*' tests/lab/*_unit_test.go | sed 's/^func //' | \
	  awk 'NR % $(words $(LAB_UNIT_PARTS)) == $* - 1' | paste -sd'|' -); \
	  test -n "$$re" || { echo "lab-unit-$*: no tests"; exit 1; }; \
	  go test -tags lab ./tests/lab/ -run "^($$re)\$$" -count=1 -timeout 20m

lab-unit-l62:
	go test -tags lab ./tests/lab/l62/ -run '^($(L62_UNIT_TESTS))$$' -count=1

# The L62 session's stand-up (runbooks/L62-ser8.md, P0): the lab Keycloak and
# an issuing port49-broker as compose project port49labl62, held until Enter.
# State is kept in ~/.cache/port49-l62 and reused; PORT49_L62_FRESH=1 starts
# over. Needs Docker with Compose v2.24.4+. No device, no TPM.
lab-l62-up:
	PORT49_L62_UP=1 go test -tags lab ./tests/lab/l62/ -run '^TestL62Up$$' -count=1 -v -timeout 10h

# The mock tier (plan 11b): every profile against a real in-process port49d. No images,
# no captures, any runner. qual-update rewrites the goldens a port49 change moved, marked
# pending_lab until the next lab run.
qual:
	go test ./internal/devicemock/... ./tests/qual/... -count=1
	go test ./internal/port49d/ -run '^TestQual' -count=1 -timeout 20m

# Fleet mode (plan 11b): N mock devices from N loopback addresses against one port49d.
# Linux. Plan 12's load validation drives it at the §5 target rate.
qual-fleet:
	PORT49_QUAL_FLEET=1 go test ./internal/port49d/ -run '^TestQualFleet$$' -count=1 -v -timeout 30m

# docs/qualified-platforms.md, generated from the profiles, goldens and notes; a test fails
# while the committed page is stale.
qualified-platforms:
	go run ./tests/qual/cmd/qualified > docs/qualified-platforms.md

# Vet a firmware and generate its mock for review (tests/qual/README.md). Commits nothing.
qual-vet:
	@test -n "$(P)" || { echo "usage: make qual-vet P=<selector>"; exit 2; }
	bash tests/qual/vet.sh $(P)

qual-update:
	PORT49_QUAL_UPDATE=1 go test ./internal/port49d/ -run '^TestQual$$' -count=1 -timeout 20m

vet:
# gofmt lists every unformatted file and fails if there is one. No tee to
# /dev/stderr: that reopens stderr with O_TRUNC, which empties a log that
# `make test && make vet > log 2>&1` is writing.
	gofmt -l . | (! grep .)
	go vet ./...
	go vet -tags compose,failmatrix ./tests/compose/...
	go vet -tags hwkey_dlopen ./...
	go vet -tags hwkey,hwkey_dlopen $(HW_PACKAGES) ./tests/lab/l60/
	go vet -tags systemd,helm,kind,image,packages ./tests/...
	go vet -tags lab ./tests/lab/

# Short fuzz pass for every FuzzXxx in the packages that parse bytes off an
# unauthenticated connection; CI-sized. keyring is here because Resolve runs
# before any admission decision has been made: it is the first code a packet
# from an unknown source reaches.
FUZZ_PACKAGES ?= ./internal/tacacs/wire ./internal/keyring

fuzz:
	@set -e; \
	for p in $(FUZZ_PACKAGES); do \
	  for f in $$(go test -list 'Fuzz.*' $$p | grep '^Fuzz'); do \
	    echo "=== $$p $$f ==="; \
	    go test $$p -run '^$$' -fuzz "^$$f$$" -fuzztime 20s || exit 1; \
	  done; \
	done

# tests/lab/captures is git-ignored: a capture holds the lab tokens and the
# breakglass password, readable by anyone with the key this repository
# publishes. This rewrites each one into tests/lab/evidence with the credential
# bytes overwritten and everything else byte-identical, which is what the
# results notes point at and what gets committed.
#
# `make lab` runs this for itself at the end of a run, so a note never cites
# evidence that does not exist. Run it by hand after editing the redactor, or to
# regenerate the evidence from captures already on disk.
evidence:
	go run ./tests/lab/cmd/redact-pcap

# The directory lab (plan 7g): OpenLDAP and Samba AD as containers, no devices, so
# no containerlab and no image beyond debian:bookworm-slim. Needs Docker with
# Compose v2.24.4+; see tests/lab/README.md, "Directories".
lab-directory: build
	go test -tags lab ./tests/lab/ -run 'TestL42|TestL43' -count=1 -v -timeout 30m

# L74 and L75 (plan 11a): three simulated regions on this host; needs sudo -n,
# PORT49_LAB_ETCD_BIN (etcd v3.6.15) and the L67 directory containers' images.
lab-regions: build
	go test -tags lab ./tests/lab/ -run '^TestRegions$$' -count=1 -timeout 120m -v

# The load harness (plan 12c): the design 5 rate against port49d and port49-broker on
# a three-member etcd, up to 150 minutes. PORT49_LAB_LOAD_CELLS=a,c runs only those cells.
# PORT49_LAB_LOAD_IN_RAM=1 (lab-only) puts both fsync paths, the session etcd's data and port49d's
# accounting spool, under /dev/shm (the directory etcds stay on disk): port49's own ceiling, not a
# deployable shape. The note says so and is written to load-<host>-ram.md, so the RAM run and
# the real-disk run (load-<host>.md, whose note names the drive) never overwrite each other. A cloud
# disk's model line names its bus, not its volume type (pd-ssd and pd-balanced read alike): say the
# volume type in PORT49_LAB_LOAD_DISK_DECLARED (free text, 64 printable characters; the note carries it as
# declared by the operator, not read from the host; make passes it through the environment untouched, never
# through the recipe's shell). A RAM run needs 9 GiB free in /dev/shm and no p49load-s* left there.
lab-load: build
	PORT49_LAB_LOAD=1 PORT49_LAB_ETCD_BIN=$(PORT49_LAB_ETCD_BIN) PORT49_LAB_LOAD_CELLS=$(PORT49_LAB_LOAD_CELLS) \
		PORT49_LAB_LOAD_IN_RAM=$(PORT49_LAB_LOAD_IN_RAM) \
		go test -tags lab ./tests/lab/ -run '^TestLoad$$' -count=1 -v -timeout 150m

# The closed lab entries, rerun under the lab lock and diffed against their notes
# (plan 11b). Beehive only. LAB_REGRESS_ARGS passes -only=<ids> or -dry-run.
lab-regress: build
	go run ./tests/lab/cmd/lab-regress -manifest tests/lab/regress.yaml $(LAB_REGRESS_ARGS)

# L50 (plan 8b): who can write a workload mapping's attribute, on Samba AD and
# the Windows Server DC. Needs Docker with Compose v2.24.4+, KVM, the cached
# evaluation ISO and PORT49_LAB_L50=1; see tests/lab/README.md, "Directories".
lab-l50: build
	PORT49_LAB_L50=1 go test -tags lab ./tests/lab/ -run '^TestL50WorkloadAttributeWriters$$' -count=1 -v -timeout 240m

# The conformance run a firmware is vetted by (plan 11b). One platform selector at a time.
# A re-vet of nxos106 re-measures L80 (closed), so PORT49_LAB_REMEASURE defaults to it there and nowhere else.
lab-qualify: build
	@test -n "$(P)" || { echo "usage: make lab-qualify P=<selector, e.g. nxos106>"; exit 2; }
	PORT49_LAB_QUALIFY=1 PORT49_LAB_REMEASURE=$${PORT49_LAB_REMEASURE:-$(if $(filter nxos106,$(P)),L80)} PORT49_LAB_PLATFORMS=$(P) go test -tags lab ./tests/lab/ -run '^TestQualify$$' -count=1 -v -timeout 180m

# L80's re-measure (decision 50 ruling 20): nxos106 over per-request TLS at the default
# idle_timeout. The harness builds bin/port49d itself, in a private clone: ARM=baseline from
# the commit before the fix, ARM=fixed from HEAD. Commit earlier evidence first (the tree must
# be clean). CELLS=s1,idle31 runs a subset.
lab-l80: build
	@case "$(ARM)" in baseline|fixed) ;; *) echo "usage: make lab-l80 ARM=baseline|fixed [CELLS=...]"; exit 2;; esac
	PORT49_L80_ARM=$(ARM) PORT49_L80_CELLS=$(CELLS) PORT49_LAB_PLATFORMS=nxos106 go test -tags lab ./tests/lab/ -run '^TestL80Remeasure$$' -count=1 -v -timeout 240m

# L84 (plan 12b, Task 15): host credential mechanisms against fence.ReadSecret. lab-l84 runs the Compose
# cells on the local images (nothing is pulled or built) and writes the note from the cells; with
# A_CELLS=<json from lab-l84-systemd> it merges the systemd cells. lab-l84-systemd runs cell (a) and its (c) in
# Task 9's container (needs `make packages` and the debian image) and writes the cells to CELLS_OUT.
# lab-l84-host runs the same two questions on the machine's own systemd (a GitHub-hosted runner, root through
# sudo, a real systemd as PID 1) and adds cells a-host and c-host to CELLS_OUT; the container renders no credentials.
L84_NOTE ?= $(CURDIR)/tests/lab/results/L84-systemd-docker.md
# go test runs in the package's directory, so the three paths are made absolute.
# L88 (plan 12c, Task 12): the reference AAA configurations on the lab images. One image per run:
#   make lab-l88 PLATFORM=eos
lab-l88: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l88 PLATFORM=<PORT49_LAB_PLATFORMS selector>"; exit 2; }
	PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL88$$' -count=1 -v -timeout 300m

# L88, cell j: the Junos reference file pasted whole, with its comments. Nothing is committed on the device.
#   make lab-l88-comments PLATFORM=vsrx
lab-l88-comments: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l88-comments PLATFORM=vsrx|vjunos"; exit 2; }
	PORT49_LAB_L88_COMMENTS=1 PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL88Comments$$' -count=1 -v -timeout 60m

# L87: SR Linux with exit-on-reject true on an ERROR and once port49d is dark. Cell (b) needs
# PORT49_LAB_ETCD_BIN (the directory holding etcd, etcdctl and etcdutl v3.6.15); the test refuses
# as INVALID without it.
lab-l87: build
	PORT49_LAB_PLATFORMS=srlinux PORT49_LAB_ETCD_BIN=$(PORT49_LAB_ETCD_BIN) go test -tags lab ./tests/lab/ -run '^TestL87$$' -count=1 -v -timeout 60m

lab-l84:
	PORT49_L84_NOTE=$(abspath $(L84_NOTE)) $(if $(A_CELLS),PORT49_L84_A_CELLS=$(abspath $(A_CELLS))) PORT49_LAB_L84=1 go test -tags lab ./tests/lab/ -run '^TestL84$$' -count=1 -v -timeout 30m

lab-l84-systemd: smoke-keyhost packages
	@test -n "$(CELLS_OUT)" || { echo "usage: make lab-l84-systemd CELLS_OUT=/path/cells.json"; exit 2; }
	rc=0; PORT49_L84_CELLS_OUT=$(abspath $(CELLS_OUT)) go test -tags systemd ./tests/systemd/ -run '^TestL84Credentials$$' -count=1 -v -timeout 30m || rc=$$?; \
	  docker rm -f port49systemd >/dev/null 2>&1; docker network rm port49systemd >/dev/null 2>&1; exit $$rc

lab-l84-host:
	@test "$$GITHUB_ACTIONS" = true -a "$$RUNNER_ENVIRONMENT" = github-hosted || { echo "INVALID: TestL84Host changes the machine's users and units; it runs only on a GitHub-hosted runner"; exit 2; }
	@test -n "$(CELLS_OUT)" || { echo "usage: make lab-l84-host CELLS_OUT=/path/cells.json"; exit 2; }
	PORT49_L84_CELLS_OUT=$(abspath $(CELLS_OUT)) go test -tags systemdhost ./tests/systemd/ -run '^TestL84Host$$' -count=1 -v -timeout 20m

# L67 (plan 9e): a person's bind and the directory-password sign-in, on
# OpenLDAP and Samba AD as containers. Needs Docker with Compose v2.24.4+
# and `make build`; see tests/lab/README.md, "Directories". Cell (g)'s etcd half
# runs on the compose stack, so it also brings up the lab's arista_eos or
# juniper_vjunos-router (TestDirectoryEndToEnd's platforms), as that test does.
lab-l67: build
	go test -tags lab ./tests/lab/ -run '^TestL67$$' -count=1 -v -timeout 45m

# L67 on the Windows Server DC (the L44 harness, on the SER8). Needs KVM, the
# cached evaluation ISO and PORT49_LAB_L67_WINDOWS=1.
lab-l67-windows: build
	PORT49_LAB_L67_WINDOWS=1 go test -tags lab ./tests/lab/ -run '^TestL67Windows$$' -count=1 -v -timeout 240m

# The identity-provider lab (plan 7h): Keycloak as a container, no devices.
# Needs Docker with Compose v2.24.4+; see tests/lab/README.md, "Identity provider".
lab-oidc: build
	go test -tags lab ./tests/lab/ -run 'TestL45|TestL46' -count=1 -v -timeout 30m

# L55 (plan 9b): Keycloak as port49's OIDC public client meets it. Needs
# Docker with Compose v2.24.4+; a few minutes. lab-oidc re-measures the closed
# L45 and L46; this runs L55 alone.
lab-oidc-l55: build
	go test -tags lab ./tests/lab/ -run 'TestL55' -count=1 -v -timeout 30m

# L61 (plan 9c): Keycloak's amr and acr for idp_mfa, a password-and-OTP realm
# flow against the same compose Keycloak. Needs Docker with Compose v2.24.4+.
lab-mfa-idp: build
	go test -tags lab ./tests/lab/ -run 'TestL61' -count=1 -v -timeout 30m

# L56 (plan 9b): port49-issued certificates end to end, bin/port49 against
# the compose stack's Keycloak, broker and vEOS. Needs the compose stack,
# containerlab, the EOS image and `make build`.
lab-oidc-agent: build
	PORT49_LAB_PLATFORMS=eos go test -tags lab ./tests/lab/ -run 'TestL56' -count=1 -v -timeout 60m

# L69 (plan 10): a Kubernetes cluster's service account tokens, on two kind
# clusters and a local port49d, no devices. Needs Docker, kind v0.29.0 on PATH
# (go install sigs.k8s.io/kind@v0.29.0), kubectl and `make build`; see
# tests/lab/README.md, "Kubernetes (L69)".
lab-k8s: build
	PORT49_LAB_K8S=1 go test -tags lab ./tests/lab/ -run '^TestL69$$' -count=1 -v -timeout 60m

# The workload CA lab (plan 8, L48): step-ca as a container and a local
# port49d, no devices. Needs Docker with Compose v2.24.4+ and `make build`;
# see tests/lab/README.md, "Workload CA and Oxidized".
lab-workload: build
	go test -tags lab ./tests/lab/ -run 'TestL48' -count=1 -v -timeout 75m

# Oxidized end to end (plan 8, L49): the compose stack with one platform, as
# `make lab` runs one at a time. Needs containerlab, the platform's image and
# `make build`.
# L90: Oxidized's host-key handling against accept-new, on vEOS.
lab-l90: build
	PORT49_LAB_PLATFORMS=eos go test -tags lab ./tests/lab/ -run '^TestL90$$' -count=1 -v -timeout 60m

# L93: XR over plain TCP under the reference configuration: whether an authentication ERROR is final.
lab-l93: build
	PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL93$$' -count=1 -v -timeout 60m

# L95 (#107): XR's requests at port49d's idle close. Needs PORT49_L95=1, set here.
lab-l95: build
	PORT49_L95=1 PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL95$$' -count=1 -v -timeout 60m

# L96: break-glass and enable on the reference with no local enable fallback. One image per run:
# make lab-l96 PLATFORM=eos|iosxe|iosxe1718|ceos436
lab-l96: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l96 PLATFORM=eos|iosxe|iosxe1718|ceos436"; exit 2; }
	PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL96$$' -count=1 -v -timeout 180m

# L97: the L96 console lines pasted badly: EOS with no enable secret, IOS XE partway through the paste. One image
# per run (cEOS has no console): make lab-l97 PLATFORM=eos|iosxe|iosxe1718
lab-l97: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l97 PLATFORM=eos|iosxe|iosxe1718"; exit 2; }
	PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL97$$' -count=1 -v -timeout 170m

# L98: the first paste of the shipped file onto a router with no AAA, with port49d running. One image per run:
# make lab-l98 PLATFORM=eos|iosxe|iosxe1718
# On IOS XE the file ships with the console's own lists commented out, and the run writes L102 (its notes, its captures).
# CONSOLE_LISTS=on turns the twelve lines on first, which is the file L98 measured, and the run writes L98 again
# (that also needs PORT49_LAB_REMEASURE=L98). The same goes for lab-l98-stops and lab-l98-backout.
lab-l98: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l98 PLATFORM=eos|iosxe|iosxe1718"; exit 2; }
	PORT49_L98_CONSOLE_LISTS="$(CONSOLE_LISTS)" PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL98$$' -count=1 -v -timeout 120m

# L100: the first paste of the shipped file onto a router with no AAA, with the router outside and inside the inventory, a bad
# line, a cut session and `commit confirmed`. One image per run (about 1.5 to 2 hours): make lab-l100 PLATFORM=xrd261
# On NX-OS, CELLS=D (a comma list of S,C,A,B,B0,B1,D,F,Stop-login,Stop-commands,Stop-config-commands) runs just those cells and writes a note
# whose name says so; it is for finding out early, not a replacement for the whole run.
lab-l100: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l100 PLATFORM=xrd261|nxos106|nxos"; exit 2; }
	PORT49_L100_CELLS="$(CELLS)" PORT49_L100_LINES="$(LINES)" PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL100$$' -count=1 -v -timeout 240m

# L100's XRd console, alone (about 10 minutes): break-glass on the container's terminal before and after the commit.
lab-l100-console: build
	PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL100Console$$' -count=1 -v -timeout 60m

# L100's console lines test (about 5 minutes): the shipped file plus a list of its own for the XRd console, with port49d answering,
# answering ERROR and stopped.
lab-l100-console-lines: build
	PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL100ConsoleLines$$' -count=1 -v -timeout 60m

# L100's console over RFC 9887 (about 20 minutes): the shipped TLS file on an enrolled XRd, with port49d answering, answering ERROR and
# stopped. LINES=1 pastes the console lines of the console lines test as well.
lab-l100-console-tls: build
	PORT49_L100_LINES="$(LINES)" PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL100ConsoleTLS$$' -count=1 -v -timeout 90m

# L103: the shipped file with servers that never answer (containers that take a SYN and have no route back; no firewall rule on
# the lab host, no timeout set). Two states,
# one deploy each, run in turn: `both` (both servers silent: break-glass's login, three commands and configuration mode, timed)
# and `first` (the first silent, port49d second: a port49 user's login and commands, timed, then break-glass, which must be
# refused). The capture is counted by header for a packet from a silent address. About 20 minutes plus two boots. A state that
# fails does not stop the other one; the target fails at the end.
# make lab-l103 PLATFORM=xrd261|iosxe|eos|nxos|vsrx [STATE=both|first] [REPEAT=2..9] [DEADTIME=1]
# REPEAT runs a state again and writes it to its own note (...-run2.md), so that the first one stays.
# DEADTIME=1 is a lab option for PLATFORM=nxos only: `deadtime 1` typed into the group after the shipped file is loaded,
# written to its own note (...-deadtime1.md). The shipped file has no such line.
lab-l103: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l103 PLATFORM=xrd261|iosxe|eos|nxos|vsrx [STATE=both|first] [REPEAT=2..9] [DEADTIME=1]"; exit 2; }
	rc=0; for s in $(or $(STATE),both first); do \
		PORT49_L103_DEADTIME=$(DEADTIME) PORT49_L103_REPEAT=$(REPEAT) PORT49_L103_STATE=$$s PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL103$$' -count=1 -v -timeout 90m || rc=1; \
	done; exit $$rc

# L103's first paste on XRd (one deploy, about 15 minutes): the same file pasted onto a router with no AAA, both servers silent:
# the pasting session after the commit, and break-glass over SSH and on the console, each step timed.
lab-l103-paste: build
	PORT49_LAB_PLATFORMS=xrd261 go test -tags lab ./tests/lab/ -run '^TestL103Paste$$' -count=1 -v -timeout 60m

# L104: IOS XE while the session etcd is full, and after the commands of the stores page's make-room block. One deploy, about 25
# minutes after the boot. It needs PORT49_LAB_ETCD_BIN (the directory holding etcd and etcdctl, v3.6.15); the test refuses as
# INVALID without it. The etcd it starts has a 16 MiB quota.
lab-l104: build
	PORT49_LAB_PLATFORMS=iosxe PORT49_LAB_ETCD_BIN=$(PORT49_LAB_ETCD_BIN) go test -tags lab ./tests/lab/ -run '^TestL104$$' -count=1 -v -timeout 90m

# L98's stop pass: order D pasted and stopped at each place the paste can stop, per image (about 30 to 47 minutes; on IOS XE
# with the console's own lists off, as shipped, expect more: each refused console login is tried again after a minute).
# make lab-l98-stops PLATFORM=eos|iosxe|iosxe1718
lab-l98-stops: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l98-stops PLATFORM=eos|iosxe|iosxe1718"; exit 2; }
	PORT49_L98_CONSOLE_LISTS="$(CONSOLE_LISTS)" PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL98StopPass$$' -count=1 -v -timeout 150m

# L102's cell T, alone (one deploy, about 20 minutes): the IOS XE file as it ships, then the console's own lists turned on and
# off again by a port49 user as the file says, with port49's accounting records from the console counted.
# make lab-l102-console-lists PLATFORM=iosxe|iosxe1718
lab-l102-console-lists: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l102-console-lists PLATFORM=iosxe|iosxe1718"; exit 2; }
	PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL102ConsoleLists$$' -count=1 -v -timeout 60m

# L98's back-out on IOS XE (about 25 minutes), with the console lists on as L98 measured it:
# make lab-l98-backout PLATFORM=iosxe|iosxe1718 CONSOLE_LISTS=on
lab-l98-backout: build
	@test -n "$(PLATFORM)" || { echo "usage: make lab-l98-backout PLATFORM=iosxe|iosxe1718 CONSOLE_LISTS=on"; exit 2; }
	PORT49_L98_CONSOLE_LISTS="$(CONSOLE_LISTS)" PORT49_LAB_PLATFORMS=$(PLATFORM) go test -tags lab ./tests/lab/ -run '^TestL98BackOut$$' -count=1 -v -timeout 60m

lab-oxidized:
	@set -e; \
	for p in $$(echo "$${PORT49_LAB_PLATFORMS:-$(LAB_PLATFORMS)}" | tr ',' ' '); do \
	  echo "=== lab-oxidized platform: $$p ==="; \
	  if ! PORT49_LAB_PLATFORMS=$$p go test -tags lab ./tests/lab/ -run 'TestL49' -count=1 -v -timeout 90m; then \
	    echo "=== lab-oxidized platform $$p FAILED; the platforms after it were not run ==="; \
	    exit 1; \
	  fi; \
	done

# L110: a device put back from an Oxidized backup, by the page's own steps, on each platform. Needs containerlab,
# the platform's image and `make build`; one platform at a time, as L49.
lab-l110: build
	@set -e; \
	for p in $$(echo "$${PORT49_LAB_PLATFORMS:-$(LAB_PLATFORMS)}" | tr ',' ' '); do \
	  echo "=== lab-l110 platform: $$p ==="; \
	  if ! PORT49_LAB_PLATFORMS=$$p go test -tags lab ./tests/lab/ -run '^TestL110Restore$$' -count=1 -v -timeout 90m; then \
	    echo "=== lab-l110 platform $$p FAILED; the platforms after it were not run ==="; \
	    exit 1; \
	  fi; \
	done

# L64 and L65 (plan 9d): `port49 ssh` under OpenSSH's accept-new and the Python
# client against each platform, one at a time as `make lab` runs them. Each
# device is reloaded once, so this is its own target. It installs
# ./clients/python[netmiko] into $HOME/lab-venv first. L53 (the host-key
# scan) is closed and runs only as `PORT49_LAB_REMEASURE=L53 go test -tags lab
# ./tests/lab/ -run TestL53HostKeyScan` with PORT49_LAB_SSH=1.
# PORT49_LAB_REMEASURE passes through from the caller's environment only; set
# it to re-measure closed entries (e.g., `PORT49_LAB_REMEASURE=L64 make
# lab-ssh`). Needs containerlab, the images and `make build`.
lab-ssh:
	@set -e; \
	for p in $$(echo "$${PORT49_LAB_PLATFORMS:-$(LAB_PLATFORMS)}" | tr ',' ' '); do \
	  echo "=== lab-ssh platform: $$p ==="; \
	  if ! PORT49_LAB_SSH=1 PORT49_LAB_REMEASURE=$${PORT49_LAB_REMEASURE} PORT49_LAB_PLATFORMS=$$p go test -tags lab ./tests/lab/ -run 'TestL64L65' -count=1 -v -timeout 180m; then \
	    echo "=== lab-ssh platform $$p FAILED; the platforms after it were not run ==="; \
	    exit 1; \
	  fi; \
	done

# L66 (plan 9d): the Ansible lookup `port49.client.token` over network_cli and
# the host keys of Ansible's connection plugins, one platform at a time. It
# installs nothing: the venv needs ansible-pylibssh and ./clients/python, and
# tests/lab/l66/.collections the platform collections (the harness names the
# command when one is missing). Needs libnss-wrapper (libssh takes its home
# from the passwd entry; every play runs under nss_wrapper with the private one),
# docker with alpine:3.22 pulled, containerlab, the images and `make build`.
lab-ansible:
	@set -e; \
	for p in $$(echo "$${PORT49_LAB_PLATFORMS:-$(LAB_PLATFORMS)}" | tr ',' ' '); do \
	  echo "=== lab-ansible platform: $$p ==="; \
	  if ! PORT49_LAB_ANSIBLE=1 PORT49_LAB_PLATFORMS=$$p go test -tags lab ./tests/lab/ -run 'TestL66' -count=1 -v -timeout 90m; then \
	    echo "=== lab-ansible platform $$p FAILED; the platforms after it were not run ==="; \
	    exit 1; \
	  fi; \
	done

# Requires containerlab and device images; see tests/lab/README.md.
#
# One `go test` per platform, because only one can be up at a time: they share
# the management subnet, the bridge address, and port 49 on the host. Within an
# invocation the topology is deployed once and every register test measures
# against it.
#
# 120m, not 30m: these are VM images that take minutes to boot, the harness
# waits up to six for each, and L5 alone holds a session open for 150 seconds.
#
# Override the set with either spelling:
#   PORT49_LAB_PLATFORMS=eos,vsrx make lab
#   make lab LAB_PLATFORMS="eos vsrx"
# `iosxe` is last for the reason `nxos` used to be: it is the platform here
# whose boot has never been measured on this host, so it sits behind the four
# that are known to work and a `make lab` with no selector gets through them
# first.
LAB_PLATFORMS ?= eos vjunos vsrx nxos iosxe

# A platform that does not measure stops the loop, and the `if` is how. `set -e`
# alone was not enough, and the reason is not the shell: it fires on a non-zero
# exit, and a platform can fail to measure while `go test` exits 0. Naming a
# platform whose image is absent used to skip every test and report success, so
# a three-platform run walked straight past it; so did a typo in a selector,
# which matched nothing and ran nothing. The harness now treats both as errors
# (see platformSelection in tests/lab/harness_test.go) and the loop says which
# platform stopped it rather than leaving that to `Error 1`.
lab:
	@set -e; \
	for p in $$(echo "$${PORT49_LAB_PLATFORMS:-$(LAB_PLATFORMS)}" | tr ',' ' '); do \
	  echo "=== lab platform: $$p ==="; \
	  if ! PORT49_LAB_PLATFORMS=$$p go test -tags lab ./tests/lab/... -count=1 -v -timeout 120m; then \
	    echo "=== lab platform $$p FAILED; the platforms after it were not run ==="; \
	    exit 1; \
	  fi; \
	done

# The container image (plan 7f, Task 1): one peer shape, never required.
image:
	docker build --target port49 --build-arg VERSION=$(VERSION) -t port49:dev .

# The image's directory and binary modes (plan 12b, Task 5): builds, then reads the
# exported filesystem. Behind the image tag so `go test ./...` never needs Docker.
image-check: image
	go test -tags image ./tests/image/ -count=1 -v

# The compose stack end to end: up, a device login, the stack recreated
# with its volumes kept, the session and the broker's state_dir kept. Needs
# Docker with Compose v2.24.4+; behind the `compose` tag so `go test ./...`
# never needs Docker.
compose-smoke:
	go test -tags compose ./tests/compose/ -skip '^($(COMPOSE_KEY_TESTS))$$' -count=1 -v -timeout 35m

# The compose tests that rotate keys and certificates by the pages' own commands, each on a stack of its own: a second CI job (compose-keys) runs them so that
# compose-smoke stays about as long as it was. tests/ci fails a name here that is not a test of tests/compose, and a test that the two targets do not split.
COMPOSE_KEY_TESTS = TestComposeIssuingCAIsLostAndMadeAgain|TestComposeSavesANewDeviceKey|TestComposeEtcdCertificates
compose-keys:
	go test -tags compose ./tests/compose/ -run '^($(COMPOSE_KEY_TESTS))$$' -count=1 -v -timeout 50m

# The design 12 failure matrix on the compose stack (plan 12c, Task 9), CI only: it
# refuses on a host with a security key attached (shapetest.RefuseOnKeyHost).
failure-matrix:
	go test -tags compose,failmatrix ./tests/compose/ -run '^TestFailureMatrix$$' -count=1 -v -timeout 40m

# Secret scanning (.gitleaks.toml). The pinned release is downloaded into bin/ and verified by
# sha256. CI runs `make leaks`, so this is the single pin: bump the version and the checksum
# together. --redact on every run: a finding's value is never printed. Never re-run a finding
# without it. --ignore-gitleaks-allow: no inline `gitleaks:allow` bypass; entries go in
# .gitleaks.toml or .gitleaksignore.
GITLEAKS_VERSION ?= 8.30.1
GITLEAKS_SHA256_LINUX_X64 = 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_FLAGS = --redact --no-banner --ignore-gitleaks-allow --config .gitleaks.toml

# The binary is named for its version, so a bump fetches the new one.
bin/gitleaks-$(GITLEAKS_VERSION):
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "install gitleaks $(GITLEAKS_VERSION) yourself and put it at bin/gitleaks-$(GITLEAKS_VERSION)"; exit 2; }
	mkdir -p bin
	curl -fsSL -o bin/gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/v$(GITLEAKS_VERSION)/gitleaks_$(GITLEAKS_VERSION)_linux_x64.tar.gz
	echo "$(GITLEAKS_SHA256_LINUX_X64)  bin/gitleaks.tar.gz" | sha256sum -c -
	tar -xzf bin/gitleaks.tar.gz -C bin gitleaks
	mv bin/gitleaks bin/gitleaks-$(GITLEAKS_VERSION)
	rm bin/gitleaks.tar.gz

# Release packages (plan 12b, Task 8). GoReleaser is pinned by sha256 like gitleaks. Run on
# 2026-10-30: the digest checked and `make packages` built the snapshot, and `make packages-check` passes
# on the debs and rpms (the client-package import test, which installs with pip, was not run).
# `make packages` builds dist/ locally and publishes and signs nothing (--snapshot
# --skip=publish,sign): signing belongs to the release workflow.
# `make packages-check` then runs tests/packages, which fails, never skips, when dist/ is empty.
GORELEASER_VERSION ?= 2.19.0
# This machine's architecture, as GoReleaser names it in its downloads: one checksum for each.
GORELEASER_ARCH = $(subst aarch64,arm64,$(shell uname -m))
GORELEASER_SHA256_x86_64 = ebc3194ad1d1b1787614405285a0039665cd4c5bd3305215a1b201600f90630b
GORELEASER_SHA256_arm64 = ef33741b684c9f62d6a21e7a3c8b051f139ea7b1d301693b67cc819c46226d53

bin/goreleaser-$(GORELEASER_VERSION):
	@test "$$(uname -s)" = Linux -a -n "$(GORELEASER_SHA256_$(GORELEASER_ARCH))" || { echo "install goreleaser $(GORELEASER_VERSION) yourself and put it at bin/goreleaser-$(GORELEASER_VERSION)"; exit 2; }
	mkdir -p bin
	curl -fsSL -o bin/goreleaser.tar.gz https://github.com/goreleaser/goreleaser/releases/download/v$(GORELEASER_VERSION)/goreleaser_Linux_$(GORELEASER_ARCH).tar.gz
	echo "$(GORELEASER_SHA256_$(GORELEASER_ARCH))  bin/goreleaser.tar.gz" | sha256sum -c -
	tar -xzf bin/goreleaser.tar.gz -C bin goreleaser
	mv bin/goreleaser bin/goreleaser-$(GORELEASER_VERSION)
	rm bin/goreleaser.tar.gz

# syft writes the list of components (SBOM) for each archive. Pinned by sha256 like GoReleaser, which finds it on the PATH.
SYFT_VERSION := 1.58.0
SYFT_ARCH = $(subst x86_64,amd64,$(GORELEASER_ARCH))
SYFT_SHA256_amd64 = 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
SYFT_SHA256_arm64 = 3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2

bin/syft-$(SYFT_VERSION)/syft:
	@test "$$(uname -s)" = Linux -a -n "$(SYFT_SHA256_$(SYFT_ARCH))" || { echo "install syft $(SYFT_VERSION) yourself and put it at bin/syft-$(SYFT_VERSION)/syft"; exit 2; }
	mkdir -p bin/syft-$(SYFT_VERSION)
	curl -fsSL -o bin/syft.tar.gz https://github.com/anchore/syft/releases/download/v$(SYFT_VERSION)/syft_$(SYFT_VERSION)_linux_$(SYFT_ARCH).tar.gz
	echo "$(SYFT_SHA256_$(SYFT_ARCH))  bin/syft.tar.gz" | sha256sum -c -
	tar -xzf bin/syft.tar.gz -C bin/syft-$(SYFT_VERSION) syft
	touch $@
	rm bin/syft.tar.gz

packages release-packages: export PATH := $(CURDIR)/bin/syft-$(SYFT_VERSION):$(PATH)
packages release-packages: bin/syft-$(SYFT_VERSION)/syft

packages: bin/goreleaser-$(GORELEASER_VERSION)
	bin/goreleaser-$(GORELEASER_VERSION) release --snapshot --clean --skip=publish,sign

# The release workflow's step: the same pinned binary, publishing (GITHUB_TOKEN in its environment).
# Never run locally; make packages is the local build. The release's text is the file for its tag, written by hand: a list of every
# commit since the last release would be too long for GitHub at the first one, and says little to a reader.
release-packages: bin/goreleaser-$(GORELEASER_VERSION)
	test -s "packaging/release-notes/$${GITHUB_REF_NAME:?}.md"
	bin/goreleaser-$(GORELEASER_VERSION) release --clean --release-notes "packaging/release-notes/$${GITHUB_REF_NAME:?}.md"

# packaging/requirements-release.txt, from the .in beside it, with hashes (plan 12b, Task 12). pip-tools
# runs from a throwaway venv under bin/ at an exact version; the .txt is never hand-edited. Its header
# records the Python that compiled it (3.14 here; the release workflow installs with 3.12). The pins of
# build and ansible-core carry no marker that differs between the two; a bump that adds a marker-gated
# dependency must be compiled with the workflow's Python.
#
# pip-tools itself installs from packaging/requirements-piptools.txt with --require-hashes (plan 13,
# Task 1). That file cannot install itself the first time, so the first compile (and any bump of
# pip-tools) is a bootstrap: with an unhashed venv (`python3 -m venv bin/piptools-venv &&
# bin/piptools-venv/bin/pip install pip-tools==<version>`), run
# `bin/piptools-venv/bin/pip-compile --generate-hashes --allow-unsafe --strip-extras
# -o packaging/requirements-piptools.txt packaging/requirements-piptools.in`, delete the venv, and run
# this target: it installs from the hashed file and writes every .txt.
#
# requirements-docs.txt is compiled for the docs job only, under Python 3.13 (DOCS_PYTHON), in a venv of
# its own: the markers in a compiled file differ between Python versions. The release workflow's 3.12 is
# unchanged. requirements-piptools.txt is compiled under python3 and installed into that venv, which is
# fine while it carries no marker; a bump that adds one must be compiled under DOCS_PYTHON too.
# DOCS_PYTHON is for this compile only: docs-build and docs-serve use python3, because the docs files
# carry no marker either and the docs job (Task 2) installs Python 3.13 as its python3.
DOCS_PYTHON ?= python3.13
requirements-release:
	python3 -m venv bin/piptools-venv
	bin/piptools-venv/bin/pip install --disable-pip-version-check --require-hashes -r packaging/requirements-piptools.txt
	bin/piptools-venv/bin/pip-compile --generate-hashes --allow-unsafe --strip-extras --quiet \
		-o packaging/requirements-release.txt packaging/requirements-release.in
	bin/piptools-venv/bin/pip-compile --generate-hashes --allow-unsafe --strip-extras --quiet \
		-o packaging/requirements-ci.txt packaging/requirements-ci.in
	bin/piptools-venv/bin/pip-compile --generate-hashes --allow-unsafe --strip-extras --quiet \
		-o packaging/requirements-piptools.txt packaging/requirements-piptools.in
	$(DOCS_PYTHON) -m venv bin/piptools-docs-venv
	bin/piptools-docs-venv/bin/pip install --disable-pip-version-check --require-hashes -r packaging/requirements-piptools.txt
	bin/piptools-docs-venv/bin/pip-compile --generate-hashes --allow-unsafe --strip-extras --quiet \
		-o packaging/requirements-docs.txt packaging/requirements-docs.in

# The documentation site (plan 13): MkDocs Material, from the hashed requirements, built --strict so a
# broken link or a page outside the nav fails. `make docs-serve` is the same venv, live-reloading.
# NO_MKDOCS_2_WARNING silences Material's MkDocs 2.0 banner, which would land in every build log.
docs-build:
	python3 -m venv bin/docs-venv
	bin/docs-venv/bin/pip install --disable-pip-version-check --require-hashes -r packaging/requirements-docs.txt
	NO_MKDOCS_2_WARNING=1 bin/docs-venv/bin/mkdocs build --strict --site-dir site

# The pages written from code (internal/docgen): the config reference now, the rest as tasks add them.
# The drift test (go test ./internal/docgen/) fails when a committed page differs from this output.
docs:
	go run ./internal/docgen/cmd/docgen

# Yubico's PIV attestation certificates, shipped in packaging/yubico/. `yubico-roots-check` fetches
# the files named in that file's "# Source:" comments (HTTPS, developers.yubico.com only) and fails
# when the set differs; the release workflow runs it. `yubico-roots-update` rewrites the file and
# fails too, so a person compares each new certificate and edits the pinned list before it merges.
yubico-roots-check:
	go run ./tests/ci/cmd/yubicoroots check

yubico-roots-update:
	go run ./tests/ci/cmd/yubicoroots update

docs-serve:
	python3 -m venv bin/docs-venv
	bin/docs-venv/bin/pip install --disable-pip-version-check --require-hashes -r packaging/requirements-docs.txt
	NO_MKDOCS_2_WARNING=1 bin/docs-venv/bin/mkdocs serve


# The Helm chart's render checks (plan 12b, Task 10). Helm is pinned by sha256 (the digest is the
# one get.helm.sh's .sha256sum and the GitHub release both give). Run on
# 2026-10-30: the digest checked and the helm-tagged tests pass against helm 3.22.0. tests/helm's helm-tagged files fail, never
# skip, when bin/helm-$(HELM_VERSION) is absent; `make test` never builds them.
HELM_VERSION ?= 3.22.0
HELM_SHA256_LINUX_AMD64 = 1e4ab49e429626cf6c6958d914248b78c9730803c2751b87627e171dc800e7bb

bin/helm-$(HELM_VERSION):
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "install helm $(HELM_VERSION) yourself and put it at bin/helm-$(HELM_VERSION)"; exit 2; }
	mkdir -p bin
	curl -fsSL -o bin/helm.tar.gz https://get.helm.sh/helm-v$(HELM_VERSION)-linux-amd64.tar.gz
	echo "$(HELM_SHA256_LINUX_AMD64)  bin/helm.tar.gz" | sha256sum -c -
	tar -xzf bin/helm.tar.gz -C bin --strip-components=1 linux-amd64/helm
	mv bin/helm bin/helm-$(HELM_VERSION)
	rm bin/helm.tar.gz

# bin/helm is the pinned binary under the name release.yml's chart job calls.
bin/helm: bin/helm-$(HELM_VERSION)
	cp bin/helm-$(HELM_VERSION) bin/helm

helm-test: bin/helm-$(HELM_VERSION)
	HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) go test -tags helm -count=1 ./tests/helm/

# The alert rules' checks (plan 12c, Task 5). promtool is pinned by sha256 (the digest is the one in the
# release's sha256sums.txt). `make alerts-check` syntax-checks the rules, then runs their unit tests;
# tests/alerts checks them against the metrics port49 registers, in `make test`.
PROMTOOL_VERSION ?= 3.5.0
PROMTOOL_SHA256_LINUX_AMD64 = e811827af26d822afb09a4f28314f61b618b12cff5369835a67f674d8b46f39a

bin/promtool-$(PROMTOOL_VERSION):
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "install promtool $(PROMTOOL_VERSION) yourself and put it at bin/promtool-$(PROMTOOL_VERSION)"; exit 2; }
	mkdir -p bin
	curl -fsSL -o bin/prometheus.tar.gz https://github.com/prometheus/prometheus/releases/download/v$(PROMTOOL_VERSION)/prometheus-$(PROMTOOL_VERSION).linux-amd64.tar.gz
	echo "$(PROMTOOL_SHA256_LINUX_AMD64)  bin/prometheus.tar.gz" | sha256sum -c -
	tar -xzf bin/prometheus.tar.gz -C bin --strip-components=1 prometheus-$(PROMTOOL_VERSION).linux-amd64/promtool
	mv bin/promtool bin/promtool-$(PROMTOOL_VERSION)
	rm bin/prometheus.tar.gz

alerts-check: bin/promtool-$(PROMTOOL_VERSION)
	bin/promtool-$(PROMTOOL_VERSION) check rules deploy/alerts/port49.rules.yaml
	bin/promtool-$(PROMTOOL_VERSION) test rules deploy/alerts/port49.rules.test.yaml

# The container and cluster smokes run with enough privilege to escape to the host if their contents are
# hostile, so they refuse to start on a host with a TPM (/dev/tpm0, /dev/tpmrm0) or a Yubico hidraw device,
# which they only stat and read from sysfs. PORT49_SMOKE_ON_KEY_HOST=1 overrides it: its owner's decision.
smoke-keyhost:
	@go run ./tests/shapes/cmd/keyhost

# The Kubernetes shape end to end (plan 12b, Task 11): the chart on a kind cluster. kind and kubectl are
# pinned by sha256 like helm. UNVERIFIED: none of these targets has run; the first `make kind-smoke` is
# the check. Behind the `kind` tag so `go test ./...` never needs Docker or a cluster, and it fails,
# never skips, without the pinned tools. The post-renderer for the fsGroup cell's red run is built
# here, test-only, and is not part of the chart.
KIND_VERSION ?= 0.29.0
KIND_SHA256_LINUX_AMD64 = c72eda46430f065fb45c5f70e7c957cc9209402ef309294821978677c8fb3284
KUBECTL_VERSION ?= 1.33.1
KUBECTL_SHA256_LINUX_AMD64 = 5de4e9f2266738fd112b721265a0c1cd7f4e5208b670f811861f699474a100a3
# The External Secrets Operator's chart, pinned by sha256 like helm: the kind smoke's group eso and lab L82 install it.
# Defined here, above kind-smoke, because a target's prerequisites are expanded when make reads the line.
ESO_VERSION ?= 2.12.0
ESO_APP_VERSION ?= v2.12.0
ESO_CHART_SHA256 = 4b584136b7311c0af8c8719d377cc5b1a7ef12c2de18f1fdb30614eab75bdeb3

bin/kind-v$(KIND_VERSION):
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "install kind v$(KIND_VERSION) yourself and put it at bin/kind-v$(KIND_VERSION)"; exit 2; }
	mkdir -p bin
	curl -fsSL -o bin/kind.dl https://github.com/kubernetes-sigs/kind/releases/download/v$(KIND_VERSION)/kind-linux-amd64
	echo "$(KIND_SHA256_LINUX_AMD64)  bin/kind.dl" | sha256sum -c -
	chmod 0755 bin/kind.dl
	mv bin/kind.dl bin/kind-v$(KIND_VERSION)

bin/kubectl-$(KUBECTL_VERSION):
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "install kubectl v$(KUBECTL_VERSION) yourself and put it at bin/kubectl-$(KUBECTL_VERSION)"; exit 2; }
	mkdir -p bin
	curl -fsSL -o bin/kubectl.dl https://dl.k8s.io/release/v$(KUBECTL_VERSION)/bin/linux/amd64/kubectl
	echo "$(KUBECTL_SHA256_LINUX_AMD64)  bin/kubectl.dl" | sha256sum -c -
	chmod 0755 bin/kubectl.dl
	mv bin/kubectl.dl bin/kubectl-$(KUBECTL_VERSION)

# Whatever the result, the cluster is deleted afterwards (the test's own guard covers a signal and the
# deadline; this covers a make killed between them). To clean up by hand after any aborted run:
# `bin/kind-v$(KIND_VERSION) delete cluster --name port49smoke`, then `kind get clusters` is empty.
# `make kind-smoke` runs every cell on one cluster. `make kind-smoke KIND_GROUP=<group>` runs one group of
# them (tests/kind/groups.go); CI runs one job per group, at the same time.
kind-smoke: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION) bin/external-secrets-$(ESO_VERSION).tgz
	docker build --target setup -t port49-setup:dev .
	go build -o bin/oldroot ./tests/kind/cmd/oldroot
	rc=0; KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) OLDROOT_BIN=$(CURDIR)/bin/oldroot KIND_GROUP=$(KIND_GROUP) \
	  ESO_CHART=$(CURDIR)/bin/external-secrets-$(ESO_VERSION).tgz \
	  go test -tags kind ./tests/kind/ -skip '^TestEnrollmentsExportRuns$$' -count=1 -v -timeout $(if $(KIND_GROUP),40m,55m) || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49smoke; exit $$rc

# The chart's enrollments export CronJob, run (plan 12c, Task 17, ruling 13): the chart on a kind cluster
# with an OpenLDAP pod (tests/lab/directory/openldap, built and loaded by the test), a directory_password
# verifier, the shipped init-enrollments Job, then the CronJob's Job twice and once more over a stale file. It runs in CI only (.github/workflows/kind.yml):
# kind's nodes are privileged containers, so smoke-keyhost refuses on a host with a TPM or a security key.
# kind-smoke skips it (its own cluster, its own job). The cluster is deleted afterwards whatever the result.
kind-enrollments: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION)
	docker build --target setup -t port49-setup:dev .
	rc=0; KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) \
	  go test -tags kind ./tests/kind/ -run '^TestEnrollmentsExportRuns$$' -count=1 -v -timeout 40m || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49enroll; exit $$rc

packages-check:
	go test -tags packages ./tests/packages/ -count=1 -v

# The history scan is of the checked-out branch only (--log-opts=HEAD), which is what CI scans;
# other local branches and refs do not fail it. The working tree is scanned through git
# (--pre-commit for tracked changes, --staged for the index), never `gitleaks dir`, which reads
# gitignored files such as the lab's env and secret files. Git gives it no file before `git add`, so the
# last line counts those.
leaks: bin/gitleaks-$(GITLEAKS_VERSION)
	bin/gitleaks-$(GITLEAKS_VERSION) git $(GITLEAKS_FLAGS) --log-opts=HEAD .
	bin/gitleaks-$(GITLEAKS_VERSION) git --pre-commit $(GITLEAKS_FLAGS) .
	bin/gitleaks-$(GITLEAKS_VERSION) git --staged $(GITLEAKS_FLAGS) .
	@n=$$(git ls-files --others --exclude-standard | wc -l); [ "$$n" -eq 0 ] || \
	  echo "make leaks: files not scanned, because git doesn't track them yet: $$n. Run git add on those you want scanned, and make leaks again"

# The index only: what .githooks/pre-commit runs on every commit.
leaks-staged: bin/gitleaks-$(GITLEAKS_VERSION)
	bin/gitleaks-$(GITLEAKS_VERSION) git --staged $(GITLEAKS_FLAGS) .

# Once per clone: every worktree of it then runs .githooks/pre-commit.
hooks:
	git config core.hooksPath .githooks

# The fsGroup cell's red run: the same install with the first design's 2755 volume root, by the
# test-only post-renderer. The test PASSES only when the kubelet's walk
# under that root leaves the broker's issuing-ca.key unusable (a broker that still issues fails it),
# so a passing target is the red result observed. It builds the setup image the test loads, and deletes the
# cluster afterwards like kind-smoke.
kind-smoke-red: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION)
	docker build --target setup -t port49-setup:dev .
	go build -o bin/oldroot ./tests/kind/cmd/oldroot
	rc=0; KIND_OLD_ROOT=1 KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) OLDROOT_BIN=$(CURDIR)/bin/oldroot \
	  go test -tags kind ./tests/kind/ -run TestKindSmoke -count=1 -v -timeout 40m || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49smoke; exit $$rc

# Lab entry L82 (plan 12b, Task 13): Secret volumes and the External Secrets Operator on kind. It runs
# in CI only (.github/workflows/lab-kind.yml): kind's nodes are privileged containers, so smoke-keyhost
# refuses on a host with a TPM or a security key. The operator's chart is pinned by sha256 like helm.
# The harness writes its results to $(LAB_OUT)/l82, which the workflow uploads as an artifact; the
# results note tests/lab/results/L82-kind.md is written from that artifact. The cluster is deleted
# afterwards whatever the result, as kind-smoke does.
LAB_OUT ?= $(CURDIR)/bin/lab-out

bin/external-secrets-$(ESO_VERSION).tgz:
	mkdir -p bin
	curl -fsSL -o bin/eso.dl https://github.com/external-secrets/external-secrets/releases/download/helm-chart-$(ESO_VERSION)/external-secrets-$(ESO_VERSION).tgz
	echo "$(ESO_CHART_SHA256)  bin/eso.dl" | sha256sum -c -
	mv bin/eso.dl bin/external-secrets-$(ESO_VERSION).tgz

lab-l82: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION) bin/external-secrets-$(ESO_VERSION).tgz
	docker build --target setup -t port49-setup:dev .
	mkdir -p $(LAB_OUT)/l82
	rc=0; KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) ESO_CHART=$(CURDIR)/bin/external-secrets-$(ESO_VERSION).tgz \
	  ESO_CHART_VERSION=$(ESO_VERSION) ESO_APP_VERSION=$(ESO_APP_VERSION) PORT49_LAB_OUT=$(LAB_OUT)/l82 \
	  PORT49_LAB_L82=1 go test -tags lab ./tests/lab/ -run '^TestL82$$' -count=1 -v -timeout 50m || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49l82; exit $$rc

# Lab entry L83 (plan 12b, Task 14): Vault Agent's injector and the Secrets Store CSI driver on kind,
# in CI only like L82. Both charts are pinned by sha256: the vault chart brings the injector and the
# Vault CSI provider, and the driver is its own chart. Vault's root token is made by the test at run
# time and is never in this file, an argument, a log or the artifact.
VAULT_VERSION ?= 0.34.1
VAULT_CHART_SHA256 = df4c37fac32496892ff1e1d6fd7954d3a402cc7b1b2b4c2226af11b8a57564c4
CSI_VERSION ?= 1.6.1
CSI_CHART_SHA256 = d312041d5334a1e5b0b9fe602a5cdcc1bfe028e0e9a4a8b3a14a24236497e1b6

bin/vault-$(VAULT_VERSION).tgz:
	mkdir -p bin
	curl -fsSL -o bin/vault.dl https://helm.releases.hashicorp.com/vault-$(VAULT_VERSION).tgz
	echo "$(VAULT_CHART_SHA256)  bin/vault.dl" | sha256sum -c -
	mv bin/vault.dl bin/vault-$(VAULT_VERSION).tgz

bin/secrets-store-csi-driver-$(CSI_VERSION).tgz:
	mkdir -p bin
	curl -fsSL -o bin/csi.dl https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts/secrets-store-csi-driver-$(CSI_VERSION).tgz
	echo "$(CSI_CHART_SHA256)  bin/csi.dl" | sha256sum -c -
	mv bin/csi.dl bin/secrets-store-csi-driver-$(CSI_VERSION).tgz

lab-l83: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION) bin/vault-$(VAULT_VERSION).tgz bin/secrets-store-csi-driver-$(CSI_VERSION).tgz
	docker build --target setup -t port49-setup:dev .
	mkdir -p $(LAB_OUT)/l83
	rc=0; KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) VAULT_CHART=$(CURDIR)/bin/vault-$(VAULT_VERSION).tgz \
	  CSI_CHART=$(CURDIR)/bin/secrets-store-csi-driver-$(CSI_VERSION).tgz \
	  VAULT_CHART_VERSION=$(VAULT_VERSION) CSI_CHART_VERSION=$(CSI_VERSION) PORT49_LAB_OUT=$(LAB_OUT)/l83 \
	  PORT49_LAB_L83=1 go test -tags lab ./tests/lab/ -run '^TestL83$$' -count=1 -v -timeout 50m || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49l83; exit $$rc

# Lab entry L85 (plan 12b, Task 16): MetalLB in BGP mode as an anycast address for port49d, on kind
# with an FRR router, in CI only like L82. The chart is pinned by sha256 and FRR's image by digest
# (tests/lab/l85_test.go). The test makes a docker network and two containers by fixed names, which
# are removed afterwards whatever the result, as is the cluster.
METALLB_VERSION ?= 0.16.1
METALLB_CHART_SHA256 = fb06bb584fcb7856f15733b2a6a2aff5b61b5c350687e341c163ae24a5938adc

bin/metallb-$(METALLB_VERSION).tgz:
	mkdir -p bin
	curl -fsSL -o bin/metallb.dl https://github.com/metallb/metallb/releases/download/metallb-chart-$(METALLB_VERSION)/metallb-$(METALLB_VERSION).tgz
	echo "$(METALLB_CHART_SHA256)  bin/metallb.dl" | sha256sum -c -
	mv bin/metallb.dl bin/metallb-$(METALLB_VERSION).tgz

lab-l85: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION) bin/metallb-$(METALLB_VERSION).tgz
	docker build --target setup -t port49-setup:dev .
	mkdir -p $(LAB_OUT)/l85
	rc=0; KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) METALLB_CHART=$(CURDIR)/bin/metallb-$(METALLB_VERSION).tgz \
	  METALLB_CHART_VERSION=$(METALLB_VERSION) PORT49_LAB_OUT=$(LAB_OUT)/l85 \
	  PORT49_LAB_L85=1 go test -tags lab ./tests/lab/ -run '^TestL85$$' -count=1 -v -timeout 50m || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49l85; \
	  docker rm -f port49l85-frr port49l85-client >/dev/null 2>&1; docker network rm port49l85dev >/dev/null 2>&1; exit $$rc

# Lab entry L39 (b) and (c) (plan 12c, Task 13): the source address port49d sees behind a NodePort Service
# under each externalTrafficPolicy, and on the host network, on kind. Runs locally or in CI like L85. The
# test makes one container by a fixed name, removed afterwards whatever the result, as is the cluster.
lab-l39: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION)
	docker build --target setup -t port49-setup:dev .
	mkdir -p $(LAB_OUT)/l39
	rc=0; KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) PORT49_LAB_OUT=$(LAB_OUT)/l39 \
	  PORT49_LAB_L39=1 go test -tags lab ./tests/lab/ -run '^TestL39$$' -count=1 -v -timeout 50m || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49l39; \
	  docker rm -f port49l39-client >/dev/null 2>&1; exit $$rc

# Lab entry L89 (plan 12c, Task 15): a Velero file-system backup (node agent) of the chart's volumes,
# a deleted namespace, a restore, and a mint and a login after it. Runs in CI like L39 (the lab-kind
# label, cell l89). Velero's CLI is pinned by the sha256 its release publishes (CHECKSUM); its server and
# the AWS plugin are pinned by image index digest. The object store is SeaweedFS's S3 gateway, not
# MinIO: MinIO stopped publishing community images in 2025. It is lab-only and the chart never names
# it. The store's credentials and the repository key are generated per run and never printed.
VELERO_VERSION ?= 1.18.4
VELERO_SHA256_LINUX_AMD64 = e520c17d8997e1c9d0a28ae013592e4473ca3bd82cb3acd132e51286263f74bf
VELERO_IMAGE = velero/velero:v$(VELERO_VERSION)@sha256:c89fb5b6d1fd6afd368e0f483e6f5555fd62851a1eada8ac5c72482e674ca17b
VELERO_AWS_PLUGIN_VERSION = 1.14.4
# The plugin is given to `velero install --plugins` by tag: Velero names the plugin's init container after the
# reference, and a digest in it is an invalid name. The digest is the integrity check, read back from the
# running pod's imageID by the harness.
VELERO_AWS_PLUGIN_IMAGE = velero/velero-plugin-for-aws:v$(VELERO_AWS_PLUGIN_VERSION)
VELERO_AWS_PLUGIN_DIGEST = sha256:c85a7fa803569e3128c33e4f5766f84ab156c8d171c9f1dd2715581d45ce98fa
OBJECT_STORE_VERSION = 4.52
OBJECT_STORE_IMAGE = chrislusf/seaweedfs:$(OBJECT_STORE_VERSION)@sha256:57877e32bb90073b37dc109b438ba66e84fd5ed9ced5f5c04f56444ef243ce59

bin/velero-v$(VELERO_VERSION):
	@test "$$(uname -sm)" = "Linux x86_64" || { echo "install velero v$(VELERO_VERSION) yourself and put it at bin/velero-v$(VELERO_VERSION)"; exit 2; }
	mkdir -p bin
	curl -fsSL -o bin/velero.tar.gz https://github.com/vmware-tanzu/velero/releases/download/v$(VELERO_VERSION)/velero-v$(VELERO_VERSION)-linux-amd64.tar.gz
	echo "$(VELERO_SHA256_LINUX_AMD64)  bin/velero.tar.gz" | sha256sum -c -
	tar -xzf bin/velero.tar.gz -C bin --strip-components=1 velero-v$(VELERO_VERSION)-linux-amd64/velero
	mv bin/velero bin/velero-v$(VELERO_VERSION)
	rm bin/velero.tar.gz

lab-l89: smoke-keyhost image build bin/kind-v$(KIND_VERSION) bin/kubectl-$(KUBECTL_VERSION) bin/helm-$(HELM_VERSION) bin/velero-v$(VELERO_VERSION)
	docker build --target setup -t port49-setup:dev .
	mkdir -p $(LAB_OUT)/l89
	rc=0; KIND_BIN=$(CURDIR)/bin/kind-v$(KIND_VERSION) KUBECTL_BIN=$(CURDIR)/bin/kubectl-$(KUBECTL_VERSION) \
	  HELM_BIN=$(CURDIR)/bin/helm-$(HELM_VERSION) VELERO_BIN=$(CURDIR)/bin/velero-v$(VELERO_VERSION) \
	  VELERO_VERSION=$(VELERO_VERSION) VELERO_IMAGE=$(VELERO_IMAGE) VELERO_AWS_PLUGIN_IMAGE=$(VELERO_AWS_PLUGIN_IMAGE) VELERO_AWS_PLUGIN_DIGEST=$(VELERO_AWS_PLUGIN_DIGEST) \
	  OBJECT_STORE_IMAGE=$(OBJECT_STORE_IMAGE) PORT49_LAB_OUT=$(LAB_OUT)/l89 \
	  PORT49_LAB_L89=1 go test -tags lab ./tests/lab/ -run '^TestL89$$' -count=1 -v -timeout 85m || rc=$$?; \
	  $(CURDIR)/bin/kind-v$(KIND_VERSION) delete cluster --name port49l89; exit $$rc

# The systemd shape end to end (plan 12b, Task 9): the port49-server package from `make packages`
# installed in a Debian container whose PID 1 is systemd. UNVERIFIED: not run. Needs Docker and a cgroup v2
# host. The container is never run with full privilege, a device or a bind mount of /dev, but it is NOT an
# isolation boundary: CAP_SYS_ADMIN with an unconfined AppArmor profile and no user namespace is a known
# container-escape set (kind's nodes are privileged, which is worse). So it refuses to start on a host with
# a TPM or a Yubico key (smoke-keyhost); CI runners have neither. sdtest.RunArgs justifies each flag. It builds tests/systemd/Dockerfile (apt and the etcd image are
# pulled by that build) and fails, never skips, when dist/ holds no package. Whatever the result, the
# container and the network are removed afterwards, by their fixed names.
systemd-smoke: smoke-keyhost packages
	rc=0; go test -tags systemd ./tests/systemd/ -run '^TestSystemdSmoke$$' -count=1 -v -timeout 30m || rc=$$?; \
	  docker rm -f port49systemd >/dev/null 2>&1; docker network rm port49systemd >/dev/null 2>&1; exit $$rc
