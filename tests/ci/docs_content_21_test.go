package ci

// Task 21: the device pages. Each string is a fact the page owes the operator.
func init() {
	mustSay["install/device/nokia-sr-linux.md"] = append(mustSay["install/device/nokia-sr-linux.md"],
		"sends no command authorization", "priv-lvl-authorization true", "services [ cli ]",
	)
	mustSay["reference/platforms/juniper-junos.md"] = append(mustSay["reference/platforms/juniper-junos.md"],
		"authentication-order tacplus", "server_names", "sni_mismatch", "Unmeasured",
	)
	mustSay["install/device/cisco-ios-xr.md"] = append(mustSay["install/device/cisco-ios-xr.md"],
		"policy-platforms.yaml",
	)
	mustSay["reference/platforms/cisco-ios-xr.md"] = append(mustSay["reference/platforms/cisco-ios-xr.md"],
		"domain name",
	)
	mustSay["install/device/cisco-ios-xe.md"] = append(mustSay["install/device/cisco-ios-xe.md"],
		"break-glass",
	)
	mustSay["reference/platforms/cisco-nx-os.md"] = append(mustSay["reference/platforms/cisco-nx-os.md"],
		"single-connect",
	)
}
