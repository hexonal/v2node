package counter

import "testing"

func TestTrafficStoragePreallocatedXrayCounters(t *testing.T) {
	c := NewTrafficCounter()
	ts := c.GetCounter("user-1")

	up1 := ts.UpXrayCounter()
	up2 := ts.UpXrayCounter()
	if up1 != up2 {
		t.Fatal("expected UpXrayCounter to return stable pre-allocated pointer")
	}
	down1 := ts.DownXrayCounter()
	down2 := ts.DownXrayCounter()
	if down1 != down2 {
		t.Fatal("expected DownXrayCounter to return stable pre-allocated pointer")
	}

	if got := up1.Add(1234); got != 1234 {
		t.Fatalf("expected Add(1234)=1234, got %d", got)
	}
	if got := down1.Add(5678); got != 5678 {
		t.Fatalf("expected Add(5678)=5678, got %d", got)
	}
	if ts.UpCounter.Load() != 1234 || ts.DownCounter.Load() != 5678 {
		t.Fatalf("unexpected counters: up=%d down=%d", ts.UpCounter.Load(), ts.DownCounter.Load())
	}
	if up1.Value() != 1234 || down1.Value() != 5678 {
		t.Fatalf("unexpected Value(): up=%d down=%d", up1.Value(), down1.Value())
	}
}
