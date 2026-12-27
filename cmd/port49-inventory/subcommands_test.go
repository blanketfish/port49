package main

import (
	"slices"
	"testing"
)

// Each subcommand reads the config file in one way, and tests/shapes runs that way against the shipped configs
// (TestThePartialReadsOfTheInventoryConfigAgreeWithTheStart, TestTheInventoryServiceConfigsLoad). A new subcommand is put here,
// with how it reads the file, and there.
var subcommandReads = map[string]string{
	"check-config": "inventory.Load, as the start does",
	"healthcheck":  "healthcheck.MetricsListen, with the program's default",
	"sync":         "inventory.StateDirOf, with the package's default",
}

func TestEverySubcommandSaysHowItReadsTheConfig(t *testing.T) {
	var have []string
	for n := range subcommands {
		have = append(have, n)
	}
	var want []string
	for n := range subcommandReads {
		want = append(want, n)
	}
	slices.Sort(have)
	slices.Sort(want)
	if !slices.Equal(have, want) {
		t.Errorf("port49-inventory has the subcommands %v and subcommandReads has %v: add the new one, and a test against the shipped configs in tests/shapes", have, want)
	}
}
