package rate

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xrate "golang.org/x/time/rate"
)

const (
	minBurstBytes  = 64 * 1024
	burstWindowDiv = 5 // 200ms burst window (bytesPerSec / 5) to smooth pacing jitter
)

// DynamicBucket wraps an atomically swappable token-bucket rate limiter
// (bytes per second). Storing a nil *xrate.Limiter disables throttling for
// both new and already-open connections immediately.
type DynamicBucket struct {
	v atomic.Pointer[xrate.Limiter]
}

func newLimiter(bytesPerSec int64) *xrate.Limiter {
	if bytesPerSec <= 0 {
		return nil
	}
	burst := int(bytesPerSec / burstWindowDiv)
	if burst < minBurstBytes {
		burst = minBurstBytes
	}
	return xrate.NewLimiter(xrate.Limit(bytesPerSec), burst)
}

func NewDynamicBucket(rate int64) *DynamicBucket {
	d := &DynamicBucket{}
	d.v.Store(newLimiter(rate))
	return d
}

func (d *DynamicBucket) Get() *xrate.Limiter {
	if d == nil {
		return nil
	}
	return d.v.Load()
}

// Update atomically swaps the underlying rate (bytes/sec). A rate <= 0
// disables throttling immediately on all connections holding this bucket.
func (d *DynamicBucket) Update(rate int64) {
	if d == nil {
		return
	}
	d.v.Store(newLimiter(rate))
}

// Wait blocks until n bytes are permitted by the current limiter or ctx is
// cancelled. Large chunks exceeding the limiter's burst are split cleanly so
// WaitN never fails with a burst-exceeded error.
func (d *DynamicBucket) Wait(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	remaining := n
	for remaining > 0 {
		lim := d.Get()
		if lim == nil {
			return nil
		}
		burst := lim.Burst()
		if burst <= 0 {
			return nil
		}
		chunk := remaining
		if chunk > burst {
			chunk = burst
		}
		if err := lim.WaitN(ctx, chunk); err != nil {
			return err
		}
		remaining -= chunk
	}
	return nil
}

type Writer struct {
	writer  buf.Writer
	limiter *DynamicBucket
	ctx     context.Context
	cancel  context.CancelFunc
}

func NewRateLimitWriter(ctx context.Context, writer buf.Writer, limiter *DynamicBucket) buf.Writer {
	if ctx == nil {
		ctx = context.Background()
	}
	wctx, cancel := context.WithCancel(ctx)
	return &Writer{
		writer:  writer,
		limiter: limiter,
		ctx:     wctx,
		cancel:  cancel,
	}
}

func (w *Writer) Close() error {
	w.cancel()
	return common.Close(w.writer)
}

func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if err := w.limiter.Wait(w.ctx, int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	return w.writer.WriteMultiBuffer(mb)
}

var (
	_ buf.TimeoutReader    = (*Reader)(nil)
	_ common.Interruptible = (*Reader)(nil)
	_ common.Closable      = (*Reader)(nil)
)

// Reader enforces rate limiting on the read (uplink) path for protocols that
// enter the dispatcher via DispatchLink (VLESS, Hysteria2, TUIC).
type Reader struct {
	reader  buf.Reader
	limiter *DynamicBucket
	ctx     context.Context
	cancel  context.CancelFunc
}

func NewRateLimitReader(ctx context.Context, reader buf.Reader, limiter *DynamicBucket) *Reader {
	if ctx == nil {
		ctx = context.Background()
	}
	rctx, cancel := context.WithCancel(ctx)
	return &Reader{
		reader:  reader,
		limiter: limiter,
		ctx:     rctx,
		cancel:  cancel,
	}
}

func (r *Reader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.reader.ReadMultiBuffer()
	if err != nil {
		return nil, err
	}
	if err := r.limiter.Wait(r.ctx, int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return nil, err
	}
	return mb, nil
}

func (r *Reader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	tr, ok := r.reader.(buf.TimeoutReader)
	if !ok {
		return nil, buf.ErrNotTimeoutReader
	}
	mb, err := tr.ReadMultiBufferTimeout(timeout)
	if err != nil {
		return nil, err
	}
	if err := r.limiter.Wait(r.ctx, int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return nil, err
	}
	return mb, nil
}

func (r *Reader) Interrupt() {
	r.cancel()
	common.Interrupt(r.reader)
}

func (r *Reader) Close() error {
	r.cancel()
	return common.Close(r.reader)
}
