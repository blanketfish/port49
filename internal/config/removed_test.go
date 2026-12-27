package config

import (
	"strings"
	"testing"
)

// A setting that was removed is refused as an unknown key, by the decoder's own words, in each file it was in:
// nothing is renamed, kept as an alias or answered with a notice.
func TestARemovedSettingIsRefusedAsUnknown(t *testing.T) {
	for _, c := range []struct{ name, yaml string }{
		{"accounting.spool_capacity", "accounting: {spool_capacity: 10}\n"},
		{"session.index_ttl", "session: {index_ttl: 1h}\n"},
		{"platforms.<name>.enable_username", "platforms: {cisco_iosxe: {enable_username: principal}}\n"},
		{"broker.directory.site_env", "broker: {directory: {site_env: SITE}}\n"},
	} {
		_, err := decodeChecked([]byte(c.yaml), RoleDaemon, "port49d.yaml")
		if err == nil || !strings.Contains(err.Error(), "an unknown field") ||
			!strings.Contains(err.Error(), "line 1") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
