package rate

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestDynamicBucketChunkedWaitAndUnthrottle(t *testing.T) {
	// 128 KB/s -> burst 128 KB; Wait with 200 KB must chunk without burst error.
	b := NewDynamicBucket(128 * 1024)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := b.Wait(ctx, 200*1024); err != nil {
		t.Fatalf("chunked Wait failed: %v", err)
	}

	// Update(0) disables throttling immediately on existing bucket pointers.
	b.Update(0)
	if b.Get() != nil {
		t.Fatal("expected nil limiter after Update(0)")
	}
	if err := b.Wait(context.Background(), 10*1024*1024); err != nil {
		t.Fatalf("unthrottled Wait failed: %v", err)
	}
}

type noopWriter struct{}

func (noopWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

type stubTimeoutReader struct {
	payload int
}

func (s stubTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.NewWithSize(int32(s.payload))
	b.Extend(int32(s.payload))
	return buf.MultiBuffer{b}, nil
}

func (s stubTimeoutReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return s.ReadMultiBuffer()
}

func TestWriterAndReaderCancelImmediately(t *testing.T) {
	// Very slow limiter: 100 bytes/sec, burst 64KB. Exhaust burst first, then verify Close/Interrupt unblocks immediately.
	b := NewDynamicBucket(100)
	if err := b.Wait(context.Background(), minBurstBytes); err != nil {
		t.Fatalf("exhaust burst: %v", err)
	}

	w := NewRateLimitWriter(context.Background(), noopWriter{}, b).(*Writer)
	doneW := make(chan error, 1)
	go func() {
		chunk := buf.NewWithSize(4096)
		chunk.Extend(4096)
		doneW <- w.WriteMultiBuffer(buf.MultiBuffer{chunk})
	}()
	time.Sleep(20 * time.Millisecond)
	_ = w.Close()
	select {
	case err := <-doneW:
		if err == nil {
			t.Fatal("expected cancelled write to return error")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("WriteMultiBuffer did not unblock after Close()")
	}

	r := NewRateLimitReader(context.Background(), stubTimeoutReader{payload: 4096}, b)
	doneR := make(chan error, 1)
	go func() {
		_, err := r.ReadMultiBuffer()
		doneR <- err
	}()
	time.Sleep(20 * time.Millisecond)
	r.Interrupt()
	select {
	case err := <-doneR:
		if err == nil {
			t.Fatal("expected interrupted read to return error")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ReadMultiBuffer did not unblock after Interrupt()")
	}
}

func TestDynamicBucketBurstWindow200ms(t *testing.T) {
	// 10 MB/s -> 200ms burst = 2 MB.
	b := NewDynamicBucket(10 * 1024 * 1024)
	lim := b.Get()
	if lim == nil {
		t.Fatal("expected non-nil limiter")
	}
	want := (10 * 1024 * 1024) / burstWindowDiv
	if lim.Burst() != want {
		t.Fatalf("expected 200ms burst %d, got %d", want, lim.Burst())
	}

	// 100 KB/s -> 200ms is 20 KB < 64 KB floor, so burst clamps to minBurstBytes.
	b.Update(100 * 1024)
	lim = b.Get()
	if lim == nil || lim.Burst() != minBurstBytes {
		t.Fatalf("expected burst clamped to minBurstBytes (%d), got %v", minBurstBytes, lim)
	}
}
