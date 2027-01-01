package policy

import "testing"

// Text typed for a device is judged word by word: every invisible character fails, and so does anything that reads as ASCII and is
// not. Honest words in another language pass.
func TestTypedTextMisleading(t *testing.T) {
	for v, want := range map[string]bool{
		"configure": false, "c\u043enfigure": true, "\u0441\u043e\u0440\u0443": true, "running\u2011config": true, "\uff43opy": true,
		"con\u200bfigure": true, "^(r\u0435load|reboot)$": true, "Z\u00fcrich": false, "^Z\u00fcrich.*$": false, "S\u00e3o Paulo": false,
		"\u041c\u043e\u0441\u043a\u0432\u0430": false, "\u6771\u4eacDC1": false, "\u0625\u0645\u0627\u0631\u0627\u062a": false,
		"cafe\u0301": false, "1\u20ac": false, "": false,
		"con\u034ffigure": true, "con\ufe0ffigure": true, "con\U000e0100figure": true, "running\uff0dconfig": true, "\uff11": true,
		"\u217donfigure": true, "\U0001d41configure": true, "rel\u0585ad": true, "bloc\u043a": true,
		"\u0440\u0435l\u043ead\u0442": true, "/^(\u0441\u043e\u0440\u0443|\u00e9)$/": true, "conf\u0131gure": true,
		"ab\u0441\u0434": true, "con\ufb01gure": true, "\ufb02ash": true, "\u201chi": true, "hi\u201d": true, "\u201ehi": true, "it\u2019s": true, "\u2018x": true, "\u2217\u2217": true, "\u0130nterface": true, "i\u0307": true, "j\u0307": true, "\u00e9\u0307": false, "running\u30fcconfig": true, "\u30b3\u30fc\u30d2\u30fc": false, "pro\u0434": true, "c\u200dd": true, "\u0645\u06cc\u200c\u062e": true,
	} {
		if got := misleading(v); got != want {
			t.Errorf("%s: %v, want %v", escaped(v), got, want)
		}
	}
}

// A name is judged mildly: the inventory and the directory spell it in any language. A look-alike inside a word with ASCII letters
// fails, so do invisible characters the script does not need; a name wholly in look-alikes is a note.
func TestNameMisleading(t *testing.T) {
	const (
		ok, note, fail = 0, 1, 2
	)
	for v, want := range map[string]int{
		"Z\u00fcrich DC1": ok, "S\u00e3o Paulo": ok, "\u6771\u4eac": ok, "\u6771\u4eacDC1": ok, "\u041c\u043e\u0441\u043a\u0432\u0430": ok,
		"CN=R\u00e9seau,OU=Groupes": ok, "CN=\u0410\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u044b,DC=example": ok,
		"\u041c\u043e\u0441\u0442-1": ok, "\u0110a\u0300 Na\u0306\u0303ng": ok, "\u0110\u00e0 N\u1eb5ng": ok, "\u041e\u041e\u041e \u0412\u0435\u043a\u0442\u043e\u0440": ok,
		"\u039a\u03c9\u03c2": ok, "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645": ok, "Sar\u0131yer": ok, "Topkap\u0131": ok, "CN=A\u011f Yap\u0131": ok,
		"Berlin \u2013 DC1": ok, "CN=Network \u2013 Admins": ok, "\u05ea\u05dc \u05d0\u05d1\u05d9\u05d1\u200f": ok, "\u0915\u094d\u200d\u0937": ok,
		"\U0001f468\u200d\U0001f4bb lab": ok, "\u0394\u03af\u03ba\u03c4\u03c5\u03bf": ok, "\u26a0\ufe0f lab": ok, "lab\ufe0f": fail, "R\u00e9seau": ok,
		"\u0410\u0422\u0421-5": note, "\u0421\u0443\u0440\u0430": note, "\u03a7\u0399\u039f": note, "\uff34\uff2f\uff2b\uff39\uff2f": note,
		"CN=\u041c\u0422\u0421,DC=example": note,
		"net\u043eps":                      fail, "CN=net\u043eps,OU=\u041e\u0442\u0434\u0435\u043b": fail, "l\u0430b": fail, "n\u00e9t\u043eps": fail, "\u041c\u043e\u0441\u043a\u0432\u0430DC1": note, "SQL\u0441\u0435\u0440\u0432\u0435\u0440": note, "\u041c\u043ec\u043a\u0432\u0430": note, "c\u200dd": fail, "con\u200bfigure": fail,
		"soft\u00adhyphen": fail, "\uff43opy": fail,
	} {
		bad, lookAlike := nameOffenders(v)
		got := ok
		switch {
		case len(bad) > 0:
			got = fail
		case lookAlike:
			got = note
		}
		if got != want {
			t.Errorf("%s: %d, want %d", escaped(v), got, want)
		}
	}
}

func TestSkeletonReadsTwoNamesTheSame(t *testing.T) {
	for _, pair := range [][2]string{{"read\u2013only", "read-only"}, {"r\u0435ad_only", "read_only"}, {"read\u200b_only", "read_only"}} {
		if skeleton(pair[0]) != skeleton(pair[1]) {
			t.Errorf("%s and %s read differently", escaped(pair[0]), pair[1])
		}
	}
}
