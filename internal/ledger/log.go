package ledger

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"sync/atomic"
)

const (
	logQueue = 4096
	logMax   = 256 << 20 // bytes before the file is rotated
)

// Log appends events to a file, one JSON object per line. A single goroutine writes,
// so recording an event never delays a response.
type Log struct {
	path    string
	max     int64
	queue   chan Event
	quit    chan struct{}
	done    chan struct{}
	dropped atomic.Uint64

	// Owned by the writing goroutine.
	file   *os.File
	buf    *bufio.Writer
	size   int64
	failed bool
}

// OpenLog opens path for appending and starts writing.
func OpenLog(path string) (*Log, error) { return openLog(path, logMax) }

func openLog(path string, max int64) (*Log, error) {
	l := &Log{path: path, max: max, queue: make(chan Event, logQueue), quit: make(chan struct{}), done: make(chan struct{})}
	if err := l.open(); err != nil {
		return nil, err
	}
	go l.run()
	return l, nil
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.file, l.buf, l.size = f, bufio.NewWriterSize(f, 64<<10), info.Size()
	return nil
}

// Add records e, or counts it as dropped when the disk cannot keep up. It never blocks.
func (l *Log) Add(e Event) {
	select {
	case l.queue <- e:
	default:
		l.dropped.Add(1)
	}
}

// Close writes what is queued and returns the number of events lost.
func (l *Log) Close() (dropped uint64) {
	close(l.quit)
	<-l.done
	return l.dropped.Load()
}

func (l *Log) run() {
	defer close(l.done)
	for {
		select {
		case e := <-l.queue:
			l.write(e)
		case <-l.quit:
			for len(l.queue) > 0 {
				l.write(<-l.queue)
			}
			l.check(l.buf.Flush())
			l.check(l.file.Close())
			return
		}
	}
}

func (l *Log) write(e Event) {
	line, err := json.Marshal(e)
	if err != nil {
		l.check(err)
		return
	}
	if l.size > 0 && l.size+int64(len(line)) >= l.max {
		l.rotate()
	}
	l.buf.Write(append(line, '\n'))
	l.size += int64(len(line)) + 1
	if len(l.queue) == 0 { // idle: let a reader see it now
		l.check(l.buf.Flush())
	}
}

// rotate moves the file to path.1, replacing the one before.
func (l *Log) rotate() {
	l.check(l.buf.Flush())
	l.check(l.file.Close())
	l.check(os.Rename(l.path, l.path+".1"))
	if err := l.open(); err != nil {
		l.check(err)
		l.file, l.buf = nil, bufio.NewWriter(failing{err})
	}
}

// check reports the first write error. The log keeps trying: a full disk may clear.
func (l *Log) check(err error) {
	if err != nil && !l.failed && !errors.Is(err, os.ErrInvalid) {
		l.failed = true
		slog.Error("botnip: events are being lost", "file", l.path, "error", err)
	}
	if err != nil && l.file != nil {
		l.buf.Reset(l.file) // bufio keeps the first error otherwise
	}
}

type failing struct{ err error }

func (f failing) Write([]byte) (int, error) { return 0, f.err }

// Read calls f for every event in path and, before those, in its rotated predecessor.
// Lines that do not parse are skipped: a crash can leave half of one.
func Read(path string, f func(Event)) error {
	old, err := os.Open(path + ".1")
	if err == nil {
		err = scan(old, f)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return scan(file, f)
}

func scan(file *os.File, f func(Event)) error {
	defer file.Close()
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var e Event
		if json.Unmarshal(lines.Bytes(), &e) == nil {
			f(e)
		}
	}
	return lines.Err()
}
