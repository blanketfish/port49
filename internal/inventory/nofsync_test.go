package inventory

import "os"

// The tests write thousands of files and read them back in the same process, so nothing here needs the disk's answer.
func init() { syncFile = func(*os.File) error { return nil } }
