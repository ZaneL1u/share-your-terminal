package metrics

import "net"

// Conn counts n returned by the underlying transport, including partial success
// with an error. It is installed exactly once at accepted mux stream -> inner SSH
// server. It excludes WSS/TLS framing and never adds SFTP progress bytes.
type Conn struct {
	net.Conn
	Epoch *Epoch
}

func (c *Conn) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	c.Epoch.bytes(n, false)
	return n, e
}
func (c *Conn) Write(p []byte) (int, error) {
	n, e := c.Conn.Write(p)
	c.Epoch.bytes(n, true)
	return n, e
}
