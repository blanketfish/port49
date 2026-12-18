package platform

import "strings"

// Nearest is the one name in known that an unknown platform name was plainly
// meant to be, or "": the same letters written another way (`Arista-EOS`), one
// whole part of it (`arista`, `junos`), or one letter dropped, added or
// swapped with its neighbour. A letter replaced by another is no hint, because
// it is how two real systems differ: cisco_iosxr is not cisco_iosxe. Two
// candidates are none.
func Nearest(name string, known []string) string {
	n := letters(name)
	if n == "" {
		return ""
	}
	for _, like := range []func(k string) bool{
		func(k string) bool { return letters(k) == n },
		func(k string) bool {
			for _, part := range strings.Split(k, "_") {
				if part == n {
					return true
				}
			}
			return false
		},
		func(k string) bool { k = letters(k); return dropped(n, k) || dropped(k, n) || swapped(n, k) },
	} {
		found, count := "", 0
		for _, k := range known {
			if like(k) {
				found = k
				count++
			}
		}
		if count == 1 {
			return found
		}
		if count > 1 {
			return ""
		}
	}
	return ""
}

// letters is s in lower case with its letters and digits alone.
func letters(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, strings.ToLower(s))
}

// dropped reports whether short is long with one letter left out.
func dropped(short, long string) bool {
	if len(long) != len(short)+1 {
		return false
	}
	i := 0
	for i < len(short) && short[i] == long[i] {
		i++
	}
	return short[i:] == long[i+1:]
}

// swapped reports whether a is b with two neighbouring letters exchanged.
func swapped(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	return i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}
