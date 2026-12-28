package port49d

import (
	"context"
	"sync"
	"time"

	"github.com/blanketfish/port49/internal/daemon/metrics"
)

// liveFileEvery is how often a changed password or certificate file is looked at (decision 82).
const liveFileEvery = time.Minute

// liveFiles looks at every registered file once a minute and at SIGHUP, one look at a time. A look returns whether a changed file
// is not in use, which is what port49_changed_file_not_in_use{file} says.
type liveFiles struct {
	m     *metrics.Metrics
	mu    sync.Mutex // one look at a time, and the list
	looks []liveLook
}

type liveLook struct {
	file string
	look func(ctx context.Context) (notInUse bool)
}

func newLiveFiles(m *metrics.Metrics) *liveFiles { return &liveFiles{m: m} }

// add registers look under file, one of the closed list of the metric's label. Its series is 0 from now on. A file added again
// replaces the earlier look: a store that was opened again after it was lost has files of its own.
func (l *liveFiles) add(file string, look func(ctx context.Context) (notInUse bool)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.looks {
		if l.looks[i].file == file {
			l.looks[i].look = look
			l.m.ChangedFileNotInUse.WithLabelValues(file).Set(0)
			return
		}
	}
	l.looks = append(l.looks, liveLook{file, look})
	l.m.ChangedFileNotInUse.WithLabelValues(file).Set(0)
}

type liveFilesKey struct{}

// withLiveFiles is ctx carrying lf, for the store's open to register the etcd client certificate with. The store is opened
// from many places, and only a server's start has files that are read again.
func withLiveFiles(ctx context.Context, lf *liveFiles) context.Context {
	return context.WithValue(ctx, liveFilesKey{}, lf)
}

// liveFilesOf is the liveFiles that ctx carries, or nil.
func liveFilesOf(ctx context.Context) *liveFiles {
	lf, _ := ctx.Value(liveFilesKey{}).(*liveFiles)
	return lf
}

// look runs every registered look once, in the order they were added.
func (l *liveFiles) look(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.looks {
		if ctx.Err() != nil {
			return
		}
		v := 0.0
		if e.look(ctx) {
			v = 1
		}
		l.m.ChangedFileNotInUse.WithLabelValues(e.file).Set(v)
	}
}

// run looks every interval until ctx ends. It does not look at once: the files were read a moment ago.
func (l *liveFiles) run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.look(ctx)
		}
	}
}
