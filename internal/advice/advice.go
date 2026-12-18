// Package advice holds the words more than one message uses to tell an
// operator what to do.
package advice

import "strings"

// What follows "restart" in every line port49d and port49-broker say that
// tells someone to restart one: what it costs, by where the sessions are.
const (
	// StoreFirst is for sessions in etcd: a start with its store away serves
	// nobody, where the process it replaces was still serving.
	StoreFirst = "after checking that the store is reachable, because a start waits for it"
	// EndsSessions is for the memory store, which a start has not to wait for
	// and which goes with the process.
	EndsSessions = "(with the memory store, a restart ends every session)"
)

// Restart is what follows "restart" for a process whose sessions are in its
// memory, or in etcd.
func Restart(inMemory bool) string {
	if inMemory {
		return EndsSessions
	}
	return StoreFirst
}

// ForMemory is line, written for a store in etcd, as a process with its
// sessions in memory says it.
func ForMemory(line string) string { return strings.ReplaceAll(line, StoreFirst, EndsSessions) }
