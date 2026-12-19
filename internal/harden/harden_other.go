//go:build !linux && !darwin

// Package harden keeps a process's memory out of core files (harden_linux.go).
package harden

// Process is Linux's and macOS's alone (harden_linux.go, harden_darwin.go);
// elsewhere the OS's own protection of a process's memory is all there is.
func Process() error { return nil }
