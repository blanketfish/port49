//go:build lab

package lab

import (
	"strings"
	"testing"
)

const l110JunosSample = "## Last commit: x\nversion 23.4R2;\nsystem {\n    host-name a;\n    login {\n        user u {\n            class c;\n        }\n    }\n}\ninterfaces {\n    fxp0 {\n        unit 0;\n    }\n}\n"

func TestJunosSegmentsJoinBackAndNameTheirBlocks(t *testing.T) {
	segs := l110Segments(l110JunosSample)
	var b strings.Builder
	for _, s := range segs {
		b.WriteString(s.Text)
	}
	if b.String() != l110JunosSample {
		t.Errorf("the segments do not join back to the configuration:\n%s", b.String())
	}
	got := strings.Join(l110BlockNames(l110JunosSample), "|")
	if got != "system {|interfaces {" {
		t.Errorf("blocks %q", got)
	}
}

func TestJunosVariantTakesOneBlockFromTheDevicesOwn(t *testing.T) {
	restored := strings.Replace(l110JunosSample, "host-name a;", "host-name RESTORED;", 1)
	restored = strings.Replace(restored, "unit 0;", "unit 9;", 1)
	own := l110JunosSample
	v := l110Variant(restored, own, "system {")
	if !strings.Contains(v, "host-name a;") || strings.Contains(v, "RESTORED") || !strings.Contains(v, "unit 9;") {
		t.Errorf("the system block should be the device's own and the interfaces block the file's:\n%s", v)
	}
	if l110Variant(own, own, "system {") != own {
		t.Error("a block equal to the device's own changes the file")
	}
	if strings.Contains(l110Variant(restored, "version 1;\n", "system {"), "system {") {
		t.Error("a block the device has none of is kept")
	}
}

func TestJunosSaidDropsEchoPromptsAndHashes(t *testing.T) {
	value := fixtureSecret(t) + fixtureSecret(t)
	out := "commit check\r\nerror: " + value + " bad\r\nuser $6$salt$" + fixtureSecret(t) + "\r\n\r\nbreakglass@x# "
	got := strings.Join(l110Said(out, []string{value}, 10, false), "|")
	if strings.Contains(got, "commit check") || strings.Contains(got, "breakglass@") || strings.Contains(got, value[:12]) || strings.Contains(got, "$6$") {
		t.Errorf("said %q", got)
	}
	if !strings.Contains(got, "error:") {
		t.Errorf("the error line is lost: %q", got)
	}
	many := "echo\n" + strings.Repeat("l\n", 30)
	if n := len(l110Said(many, nil, 5, true)); n != 5 {
		t.Errorf("%d lines, want 5", n)
	}
}
