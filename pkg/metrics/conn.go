package metrics

import (
	"net"
	"sync"
)

// ClientListener counts accepted client sockets, including HTTP keep-alive and hijacked tunnels.
type ClientListener struct {
	net.Listener
	Metrics *Metrics
}

func (l ClientListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.Metrics.ConnectionStarted()
	return &clientConn{Conn: conn, metrics: l.Metrics}, nil
}

type clientConn struct {
	net.Conn
	metrics *Metrics
	once    sync.Once
}

func (c *clientConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.metrics.ConnectionEnded)
	return err
}

func (c *clientConn) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}

// Upstream counts wire bytes at the target socket, excluding proxy authentication.
func (m *Metrics) Upstream(conn net.Conn) net.Conn {
	return &upstreamConn{Conn: conn, metrics: m}
}

type upstreamConn struct {
	net.Conn
	metrics *Metrics
}

func (c *upstreamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.metrics.AddBytesReceived(int64(n))
	return n, err
}

func (c *upstreamConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.metrics.AddBytesSent(int64(n))
	return n, err
}

func (c *upstreamConn) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}
