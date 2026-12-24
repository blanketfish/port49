// Command compose-pki writes deploy/compose/local/ for a trial of the
// compose stack (plan 7f, Task 1): etcd's CA, members and users, the
// broker's PKI with client certificates, the device key and the two sealing key
// files (no env file). It protects nothing real, is valid 24h unless -valid says
// another time, and the directory is git-ignored. A deployment brings its own PKI
// (deploy/compose/README.md).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/blanketfish/port49/internal/testpki"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compose-pki", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "deploy/compose/local", "directory to write into")
	email := fs.String("email", "alice@example.com", "the client certificate's email SAN")
	valid := fs.Duration("valid", 24*time.Hour, "how long every certificate is valid, from 1h to 720h (a Go duration, such as 72h)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *valid < testpki.MinComposeValid || *valid > testpki.MaxComposeValid {
		fmt.Fprintf(stderr, "compose-pki: -valid %v is outside the allowed range: use 1h to 720h, for example -valid 72h\n", *valid)
		return 2
	}
	if err := testpki.WriteComposeValid(*out, *email, time.Now(), *valid); err != nil {
		fmt.Fprintln(stderr, "compose-pki:", err)
		return 1
	}
	fmt.Fprintf(stdout, "compose-pki: wrote %s (valid %s)\n", *out, say(*valid))
	return 0
}

// say is d as the person typed it: 72h, not 72h0m0s, unless it is not whole hours.
func say(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return d.String()
}
