package dispatcher

import (
	"sync/atomic"
	"time"

	"github.com/wyx2685/v2node/common/rate"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

var (
	_ buf.TimeoutReader    = (*CounterReader)(nil)
	_ common.Interruptible = (*CounterReader)(nil)
	_ common.Closable      = (*CounterReader)(nil)

	_ buf.TimeoutReader    = (*cancellableTimeoutReader)(nil)
	_ common.Interruptible = (*cancellableTimeoutReader)(nil)
	_ common.Closable      = (*cancellableTimeoutReader)(nil)
)

type CounterReader struct {
	Reader  buf.Reader
	Counter *atomic.Int64
}

func (c *CounterReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	tr, ok := c.Reader.(buf.TimeoutReader)
	if !ok {
		return nil, buf.ErrNotTimeoutReader
	}
	mb, err := tr.ReadMultiBufferTimeout(timeout)
	if err != nil {
		return nil, err
	}
	if mb.Len() > 0 {
		c.Counter.Add(int64(mb.Len()))
	}
	return mb, nil
}

func (c *CounterReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := c.Reader.ReadMultiBuffer()
	if err != nil {
		return nil, err
	}
	if mb.Len() > 0 {
		c.Counter.Add(int64(mb.Len()))
	}
	return mb, nil
}

func (c *CounterReader) Interrupt() {
	common.Interrupt(c.Reader)
}

func (c *CounterReader) Close() error {
	return common.Close(c.Reader)
}

// cancellableTimeoutReader wraps a buf.Reader with ReadMultiBufferTimeout using
// a stoppable time.NewTimer instead of Xray's buf.TimeoutWrapperReader (which
// spawns an uncancellable `go func() { time.Sleep(duration); close(...) }()`
// goroutine per sniffing attempt). It is only attached when sniffing is enabled
// and falls back to a lock-free direct call once no timed read is pending.
type cancellableTimeoutReader struct {
	reader  buf.Reader
	pending atomic.Bool
	done    chan struct{}
	mb      buf.MultiBuffer
	err     error
}

func newCancellableTimeoutReader(r buf.Reader) buf.TimeoutReader {
	if ctr, ok := r.(*cancellableTimeoutReader); ok {
		return ctr
	}
	if tr, ok := r.(buf.TimeoutReader); ok {
		// Only reuse an existing TimeoutReader if it natively implements
		// ReadMultiBufferTimeout (e.g. *pipe.Reader). CounterReader and
		// rate.Reader satisfy buf.TimeoutReader statically by forwarding to
		// their inner reader, which may not implement it.
		switch r.(type) {
		case *CounterReader, *rate.Reader:
		default:
			return tr
		}
	}
	return &cancellableTimeoutReader{reader: r}
}

func (r *cancellableTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.pending.Load() {
		<-r.done
		r.pending.Store(false)
		r.done = nil
		mb, err := r.mb, r.err
		r.mb, r.err = nil, nil
		return mb, err
	}
	return r.reader.ReadMultiBuffer()
}

func (r *cancellableTimeoutReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if !r.pending.Load() {
		ch := make(chan struct{})
		r.done = ch
		r.pending.Store(true)
		go func() {
			r.mb, r.err = r.reader.ReadMultiBuffer()
			close(ch)
		}()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-r.done:
		r.pending.Store(false)
		r.done = nil
		mb, err := r.mb, r.err
		r.mb, r.err = nil, nil
		return mb, err
	case <-timer.C:
		return nil, nil
	}
}

func (r *cancellableTimeoutReader) Interrupt() {
	common.Interrupt(r.reader)
}

func (r *cancellableTimeoutReader) Close() error {
	return common.Close(r.reader)
}
