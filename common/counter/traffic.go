package counter

import (
	"sync"
	"sync/atomic"
)

type TrafficCounter struct {
	Counters sync.Map
}

type TrafficStorage struct {
	UpCounter   atomic.Int64
	_           [56]byte // pad to 64B cache line to avoid false sharing on multi-core hosts
	DownCounter atomic.Int64
	_           [56]byte
	upXray      XrayTrafficCounter
	downXray    XrayTrafficCounter
}

func newTrafficStorage() *TrafficStorage {
	ts := &TrafficStorage{}
	ts.upXray.V = &ts.UpCounter
	ts.downXray.V = &ts.DownCounter
	return ts
}

// UpXrayCounter returns a pre-allocated stats.Counter view of UpCounter so
// callers do not allocate a wrapper struct on every connection.
func (ts *TrafficStorage) UpXrayCounter() *XrayTrafficCounter {
	if ts.upXray.V == nil {
		return &XrayTrafficCounter{V: &ts.UpCounter}
	}
	return &ts.upXray
}

// DownXrayCounter returns a pre-allocated stats.Counter view of DownCounter so
// callers do not allocate a wrapper struct on every connection.
func (ts *TrafficStorage) DownXrayCounter() *XrayTrafficCounter {
	if ts.downXray.V == nil {
		return &XrayTrafficCounter{V: &ts.DownCounter}
	}
	return &ts.downXray
}

func NewTrafficCounter() *TrafficCounter {
	return &TrafficCounter{}
}

func (c *TrafficCounter) GetCounter(uuid string) *TrafficStorage {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage)
	}
	newStorage := newTrafficStorage()
	if cts, loaded := c.Counters.LoadOrStore(uuid, newStorage); loaded {
		return cts.(*TrafficStorage)
	}
	return newStorage
}

func (c *TrafficCounter) GetUpCount(uuid string) int64 {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage).UpCounter.Load()
	}
	return 0
}

func (c *TrafficCounter) GetDownCount(uuid string) int64 {
	if cts, ok := c.Counters.Load(uuid); ok {
		return cts.(*TrafficStorage).DownCounter.Load()
	}
	return 0
}

func (c *TrafficCounter) Len() int {
	length := 0
	c.Counters.Range(func(_, _ interface{}) bool {
		length++
		return true
	})
	return length
}

func (c *TrafficCounter) Reset(uuid string) {
	if cts, ok := c.Counters.Load(uuid); ok {
		cts.(*TrafficStorage).UpCounter.Store(0)
		cts.(*TrafficStorage).DownCounter.Store(0)
	}
}

func (c *TrafficCounter) Delete(uuid string) {
	c.Counters.Delete(uuid)
}

func (c *TrafficCounter) Rx(uuid string, n int) {
	cts := c.GetCounter(uuid)
	cts.DownCounter.Add(int64(n))
}

func (c *TrafficCounter) Tx(uuid string, n int) {
	cts := c.GetCounter(uuid)
	cts.UpCounter.Add(int64(n))
}
