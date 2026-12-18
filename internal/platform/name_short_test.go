package platform

import (
	"strings"
	"testing"
)

// What people paste a secret after in a name, where no device's command has the word (#128).
func TestASecretAfterAShortFormIsHiddenInAName(t *testing.T) {
	secret := testSecret(t)
	for _, word := range []string{"passwd", "pwd", "psk", "apikey", "api_key", "api-key", "auth-key", "bearer"} {
		for _, w := range []string{word, strings.ToUpper(word), strings.ToUpper(word[:1]) + word[1:]} {
			for _, s := range []string{"core1 " + w + " " + secret, w + " " + secret, "core1 " + w + "=" + secret,
				"core1 " + w + ": " + secret, "core1 (" + w + ":" + secret + ")", "core1," + w + "," + secret,
				"core1 --" + w + " " + secret} {
				got := HideSecrets(s)
				if strings.Contains(got, secret) || !strings.Contains(got, Redacted) || !strings.Contains(got, w) {
					t.Errorf("%s", strings.ReplaceAll(got, secret, "<SECRET>"))
				}
				if again := HideSecrets(got); again != got {
					t.Errorf("%q is read again as %q", got, again)
				}
			}
		}
	}
}

// The new words count whole alone: the start of one is an ordinary word, as `API` and `Bear` are. `pw` is not one of
// them: it is a pseudowire, and an operator's initials for a place.
func TestANameNearAShortFormPrintsWhole(t *testing.T) {
	for _, s := range []string{"API gateway 1", "Api server rack 2", "Bear Creek switch 1", "Bea Arthur Hall 2", "Auth server switch",
		"Passwall leaf 3", "PWDs rack 2", "PSKov site 1", "Forbearer lab 2", "api-gateway rack 4", "auth-proxy node 3",
		"PW-1", "pw2 rack", "PW 100 to core2", "PW 1 rack", "pw leaf 3", "PW: site 4", "P&W plant 2"} {
		if got := HideSecrets(s); got != s {
			t.Errorf("%s prints %s", s, got)
		}
	}
}

// The new words are read in a name, never in a device's command.
func TestAShortFormHidesNothingInACommand(t *testing.T) {
	for _, command := range []string{"show bearer 5 detail", "show psk lab", "dir pwd flash"} {
		if got, hid := Redact(AllRedactions(), strings.Fields(command)); hid {
			t.Errorf("%s is recorded %s", command, strings.Join(got, " "))
		}
	}
}
