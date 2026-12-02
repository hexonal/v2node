package rate

import (
	"context"
	"net"
)

func NewConnRateLimiter(c net.Conn, l *DynamicBucket) *Conn {
	return &Conn{
		Conn:    c,
		limiter: l,
	}
}

type Conn struct {
	net.Conn
	limiter *DynamicBucket
}

func (c *Conn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if n > 0 && c.limiter != nil {
		if werr := c.limiter.Wait(context.Background(), n); werr != nil && err == nil {
			return n, werr
		}
	}
	return n, err
}

func (c *Conn) Write(b []byte) (n int, err error) {
	if len(b) > 0 && c.limiter != nil {
		if err := c.limiter.Wait(context.Background(), len(b)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(b)
}
