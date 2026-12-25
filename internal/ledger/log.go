package ledger

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	logQueue = 4096
	logMax   = 256 << 20 // bytes before the file is rotated
	logKept  = 4         // rotated files, path.1 the newest
	// A network that floods the log would rotate everybody's evidence away. It logs this
	// many events a second, after a first this many.
	netRate  = 20
	netBurst = 1200
	maxNets  = 65_536 // networks whose allowance is remembered
)

// Log appends events to a file, one JSON object per line. A single goroutine writes,
// so recording an event never delays a response.
type Log struct {
	path    string
	max     int64
	queue   chan Event
	quit    chan struct{}
	done    chan struct{}
	dropped atomic.Uint64 // the disk could not keep up
	limited atomic.Uint64 // the network had logged too much

	mu   sync.Mutex
	nets map[netip.Prefix]*allowance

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

// Add records e, unless its network has logged too much or the disk cannot keep up.
// It never blocks.
func (l *Log) Add(e Event) {
	if !l.allow(e) {
		l.limited.Add(1)
		return
	}
	select {
	case l.queue <- e:
	default:
		l.dropped.Add(1)
	}
}

// allowance is how many events a network may still log, as of at.
type allowance struct {
	events float64
	at     time.Time
}

// allow takes one event from the allowance of e's network: one IPv4 address, or one
// IPv6 /48, which holds tens of thousands of sessions.
func (l *Log) allow(e Event) bool {
	ip, err := netip.ParseAddr(e.IP)
	if err != nil {
		return true
	}
	network := netip.PrefixFrom(ip, ip.BitLen())
	if ip.Is6() {
		network, _ = ip.Prefix(48)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.nets[network]
	if a == nil {
		if len(l.nets) >= maxNets || l.nets == nil {
			l.nets = make(map[netip.Prefix]*allowance) // all start over, which takes as many networks again
		}
		a = &allowance{events: netBurst, at: e.Time}
		l.nets[network] = a
	}
	a.events = min(netBurst, a.events+max(e.Time.Sub(a.at).Seconds(), 0)*netRate)
	a.at = e.Time
	if a.events < 1 {
		return false
	}
	a.events--
	return true
}

// Close writes what is queued. It returns how many events were lost because the disk
// could not keep up, and how many were left out because their network logged too much.
func (l *Log) Close() (dropped, limited uint64) {
	close(l.quit)
	<-l.done
	return l.dropped.Load(), l.limited.Load()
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

// rotate moves the file to path.1, path.1 to path.2 and so on. The oldest goes.
func (l *Log) rotate() {
	l.check(l.buf.Flush())
	l.check(l.file.Close())
	for n := logKept - 1; n > 0; n-- {
		if err := os.Rename(rotated(l.path, n), rotated(l.path, n+1)); !errors.Is(err, fs.ErrNotExist) {
			l.check(err)
		}
	}
	l.check(os.Rename(l.path, rotated(l.path, 1)))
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

func rotated(path string, n int) string { return path + "." + strconv.Itoa(n) }

// Read calls f for every event in path and, before those, in its rotated predecessors.
// Lines that do not parse are skipped: a crash can leave half of one.
func Read(path string, f func(Event)) error {
	for n := logKept; n > 0; n-- {
		old, err := os.Open(rotated(path, n))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = scan(old, f)
		}
		if err != nil {
			return err
		}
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
