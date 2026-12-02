package dispatcher

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wyx2685/v2node/common/rate"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
)

type blockingTimeoutReader struct {
	interrupted atomic.Bool
	closed      atomic.Bool
	blockCh     chan struct{}
}

func (b *blockingTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	chunk := buf.NewWithSize(4096)
	chunk.Extend(4096)
	return buf.MultiBuffer{chunk}, nil
}

func (b *blockingTimeoutReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return b.ReadMultiBuffer()
}

func (b *blockingTimeoutReader) Interrupt() {
	b.interrupted.Store(true)
}

func (b *blockingTimeoutReader) Close() error {
	b.closed.Store(true)
	return nil
}

func TestCounterReaderForwardsInterruptAndCloseThroughRateLimitReader(t *testing.T) {
	// Verify the exact uplink reader chain built by DispatchLink:
	// CounterReader -> RateLimitReader -> underlying reader.
	base := &blockingTimeoutReader{}
	bucket := rate.NewDynamicBucket(128 * 1024)
	var upCounter atomic.Int64

	rlReader := rate.NewRateLimitReader(context.Background(), base, bucket)
	cr := &CounterReader{
		Reader:  rlReader,
		Counter: &upCounter,
	}

	mb, err := cr.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("ReadMultiBuffer: %v", err)
	}
	if upCounter.Load() != 4096 {
		t.Fatalf("expected uplink counter 4096, got %d", upCounter.Load())
	}
	buf.ReleaseMulti(mb)

	// common.Interrupt and common.Close must reach through CounterReader -> RateLimitReader -> base.
	common.Interrupt(cr)
	if !base.interrupted.Load() {
		t.Fatal("expected CounterReader.Interrupt() to propagate to underlying reader")
	}
	if err := common.Close(cr); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !base.closed.Load() {
		t.Fatal("expected CounterReader.Close() to propagate to underlying reader")
	}
}

type plainSlowReader struct {
	reads       atomic.Int32
	interrupted atomic.Bool
	releaseCh   chan struct{}
	payload     []byte
}

func (p *plainSlowReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	n := p.reads.Add(1)
	if n == 1 {
		<-p.releaseCh
	}
	b := buf.New()
	_, _ = b.Write(p.payload)
	return buf.MultiBuffer{b}, nil
}

func (p *plainSlowReader) Interrupt() {
	p.interrupted.Store(true)
	select {
	case <-p.releaseCh:
	default:
		close(p.releaseCh)
	}
}

func TestCancellableTimeoutReaderTimeoutAndResume(t *testing.T) {
	base := &plainSlowReader{
		releaseCh: make(chan struct{}),
		payload:   []byte("hello-sniff"),
	}
	tr := newCancellableTimeoutReader(base)

	// First timed read times out cleanly with (nil, nil) and starts exactly one read goroutine.
	mb, err := tr.ReadMultiBufferTimeout(25 * time.Millisecond)
	if err != nil || mb != nil {
		t.Fatalf("expected (nil, nil) on timeout, got (%v, %v)", mb, err)
	}
	// Second timed read while still pending must NOT spawn a duplicate ReadMultiBuffer call.
	mb, err = tr.ReadMultiBufferTimeout(25 * time.Millisecond)
	if err != nil || mb != nil {
		t.Fatalf("expected (nil, nil) on second timeout, got (%v, %v)", mb, err)
	}
	if got := base.reads.Load(); got != 1 {
		t.Fatalf("expected single in-flight read goroutine, got %d", got)
	}

	// Unblock underlying reader; ReadMultiBuffer() must collect the pending chunk without loss.
	close(base.releaseCh)
	mb, err = tr.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("ReadMultiBuffer after timeout: %v", err)
	}
	if mb.String() != "hello-sniff" {
		t.Fatalf("expected payload %q, got %q", "hello-sniff", mb.String())
	}
	buf.ReleaseMulti(mb)

	// Steady-state ReadMultiBuffer takes lock-free direct path.
	mb2, err := tr.ReadMultiBuffer()
	if err != nil || mb2.String() != "hello-sniff" {
		t.Fatalf("steady-state ReadMultiBuffer failed: mb=%q err=%v", mb2.String(), err)
	}
	buf.ReleaseMulti(mb2)
}

func TestCachedReaderDrainedFastPathAndInterrupt(t *testing.T) {
	base := &blockingTimeoutReader{}
	bucket := rate.NewDynamicBucket(0)
	var upCounter atomic.Int64
	rlReader := rate.NewRateLimitReader(context.Background(), base, bucket)
	cr := &CounterReader{Reader: rlReader, Counter: &upCounter}
	ctr := newCancellableTimeoutReader(cr)

	cached := &cachedReader{reader: ctr}
	peek := buf.New()
	defer peek.Release()
	if err := cached.Cache(peek, 100*time.Millisecond); err != nil {
		t.Fatalf("Cache: %v", err)
	}
	if peek.Len() == 0 {
		t.Fatal("expected non-empty peek buffer")
	}
	if cached.drained.Load() {
		t.Fatal("expected drained=false before first ReadMultiBuffer")
	}

	mb, err := cached.ReadMultiBuffer()
	if err != nil || mb.Len() != 4096 {
		t.Fatalf("first ReadMultiBuffer failed: len=%d err=%v", mb.Len(), err)
	}
	buf.ReleaseMulti(mb)
	if !cached.drained.Load() {
		t.Fatal("expected drained=true after draining cache")
	}

	// Subsequent read hits lock-free fast path directly to underlying reader.
	mb2, err := cached.ReadMultiBuffer()
	if err != nil || mb2.Len() != 4096 {
		t.Fatalf("fast-path ReadMultiBuffer failed: len=%d err=%v", mb2.Len(), err)
	}
	buf.ReleaseMulti(mb2)

	// Interrupt on cachedReader must propagate through cancellableTimeoutReader -> CounterReader -> RateLimitReader -> base.
	common.Interrupt(cached)
	if !base.interrupted.Load() {
		t.Fatal("expected cachedReader.Interrupt() to propagate to underlying reader")
	}
}
