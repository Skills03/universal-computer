package run

import (
	"errors"
	"sync"
)

// ErrDiscarded is returned when a stream reader falls behind the buffer.
var ErrDiscarded = errors.New("output discarded: reader too slow")

// stream is a bounded byte buffer with blocking readers: a pipe in memory.
type stream struct {
	mu     sync.Mutex
	ch     chan struct{}
	buf    []byte
	base   int64
	max    int
	closed bool
}

func newStream(max int) *stream {
	return &stream{ch: make(chan struct{}), max: max}
}

func (s *stream) wake() {
	close(s.ch)
	s.ch = make(chan struct{})
}

// Write appends to the buffer, dropping the oldest data past max.
func (s *stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, nil
	}
	s.buf = append(s.buf, p...)
	if len(s.buf) > s.max {
		drop := len(s.buf) - s.max
		s.buf = s.buf[drop:]
		s.base += int64(drop)
	}
	s.wake()
	return len(p), nil
}

// Close marks the stream ended and wakes all readers.
func (s *stream) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.wake()
	}
	s.mu.Unlock()
	return nil
}

// reader consumes the stream from a snapshot point.
type reader struct {
	s     *stream
	start int64
	once  bool // wait-style: only the first read blocks
	read  bool
}

// newReader returns a reader positioned at the earliest available data.
func (s *stream) newReader() *reader {
	s.mu.Lock()
	start := s.base
	s.mu.Unlock()
	return &reader{s: s, start: start}
}

// Read blocks until data is available at off (relative to the snapshot),
// the stream closes, or the reader has already been consumed.
func (r *reader) Read(p []byte, off int64) (int, error) {
	s := r.s
	s.mu.Lock()
	for {
		target := r.start + off
		if target < s.base {
			s.mu.Unlock()
			return 0, ErrDiscarded
		}
		if target < s.base+int64(len(s.buf)) {
			n := copy(p, s.buf[target-s.base:])
			s.mu.Unlock()
			return n, nil
		}
		if s.closed {
			s.mu.Unlock()
			return 0, nil
		}
		ch := s.ch
		s.mu.Unlock()
		<-ch
		s.mu.Lock()
	}
}
