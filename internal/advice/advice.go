// Package advice holds the words more than one message uses to tell an
// operator what to do.
package advice

// StoreFirst follows "restart" in every line port49d and port49-broker say
// that tells someone to restart one: a start with its store away serves
// nobody, where the process it replaces was still serving.
const StoreFirst = "after checking that the store is reachable, because a start waits for it"
