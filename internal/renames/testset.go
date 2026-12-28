package renames

// SetEntriesForTest replaces the table until the returned function is called. Only renamestest calls it (tests/ci checks), and
// no program links renamestest.
func SetEntriesForTest(entries []Entry) (restore func()) {
	old := table
	table = append([]Entry(nil), entries...)
	return func() { table = old }
}
