package main

import "github.com/blanketfish/port49/internal/harden"

// hardenProcess is harden.Process, a var for the tests that call run in the test binary.
var hardenProcess = harden.Process
