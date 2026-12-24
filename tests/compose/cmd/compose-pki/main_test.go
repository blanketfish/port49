package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidSetsTheValidityAndTheOutputLineSaysIt(t *testing.T) {
	for args, want := range map[string]string{
		"":            "(valid 24h)",
		"-valid 72h":  "(valid 72h)",
		"-valid 720h": "(valid 720h)",
		"-valid 90m":  "(valid 1h30m0s)",
	} {
		dir := filepath.Join(t.TempDir(), "local")
		argv := []string{"-out", dir}
		if args != "" {
			argv = append(argv, strings.Fields(args)...)
		}
		var out, errOut bytes.Buffer
		if code := run(argv, &out, &errOut); code != 0 || !strings.Contains(out.String(), want) {
			t.Fatalf("%q: exit %d, out %q, err %q; want %q", args, code, out.String(), errOut.String(), want)
		}
		if _, err := os.Stat(filepath.Join(dir, "etcd", "ca.pem")); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
	}
}

func TestValidOutsideItsRangeIsRefusedWithTheRange(t *testing.T) {
	for _, v := range []string{"30m", "721h", "0s", "-5h", "soon"} {
		dir := filepath.Join(t.TempDir(), "local")
		var out, errOut bytes.Buffer
		code := run([]string{"-out", dir, "-valid", v}, &out, &errOut)
		if code == 0 || (!strings.Contains(errOut.String(), "1h to 720h") && v != "soon") {
			t.Errorf("-valid %s: exit %d, err %q", v, code, errOut.String())
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("-valid %s wrote %s", v, dir)
		}
	}
}
