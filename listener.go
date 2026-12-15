package ipguard

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"

	"go.uber.org/zap"
)

// filterListener decides the fate of a TCP connection before handing it to
// Caddy. Peers that require domain inspection are wrapped and inspected on
// their first Read, so a slow client cannot stall the accept loop.
type filterListener struct {
	net.Listener
	cfg *Config
}

func (l *filterListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		peer, ok := peerIP(conn.RemoteAddr())
		if !ok {
			// Unix sockets and other non-IP peers have no address to match.
			l.cfg.logNoPeer(conn.RemoteAddr())
			return conn, nil
		}

		port, portKnown := localPort(conn.LocalAddr())
		switch l.cfg.initialDecision(peer, port, portKnown) {
		case initialAllow:
			return conn, nil
		case initialReject:
			l.cfg.logRejected(peer, port, portKnown, "", "ip_list")
			_ = conn.Close()
			// Do not expose the rejected connection to the server.
		case initialInspect:
			return newInspectConn(conn, l.cfg, peer, port, portKnown), nil
		}
	}
}

// inspectConn is a connection whose first Read determines whether the peer is
// within the configured domain scope. If it is not, the connection is closed
// without writing anything. If it is, the bytes read during inspection are
// replayed from the buffered reader.
type inspectConn struct {
	net.Conn

	cfg       *Config
	peer      netip.Addr
	port      int
	portKnown bool

	once     sync.Once
	reader   io.Reader
	rejected bool
}

func newInspectConn(conn net.Conn, cfg *Config, peer netip.Addr, port int, portKnown bool) *inspectConn {
	return &inspectConn{
		Conn:      conn,
		cfg:       cfg,
		peer:      peer,
		port:      port,
		portKnown: portKnown,
	}
}

func (c *inspectConn) Read(p []byte) (int, error) {
	c.once.Do(c.inspect)
	if c.rejected {
		return 0, io.EOF
	}
	return c.reader.Read(p)
}

func (c *inspectConn) inspect() {
	domain, known, timedOut, replay := sniffDomainWithTimeout(c.Conn, c.cfg.inspectTimeout)

	switch {
	case timedOut:
		c.reject("inspect_timeout", "")
	case !known:
		c.reject("unknown_domain", "")
	case c.cfg.domains.matches(domain):
		c.reject("ip_list", domain)
	default:
		// The domain is known and outside the configured scope, so the IP rule
		// does not apply. Replay every byte consumed during inspection before
		// continuing with the connection.
		c.reader = io.MultiReader(bytes.NewReader(replay), c.Conn)
	}
}

func (c *inspectConn) reject(reason, domain string) {
	c.rejected = true
	_ = c.Close()
	c.cfg.logRejected(c.peer, c.port, c.portKnown, domain, reason)
}

func (c *Config) logRejected(peer netip.Addr, port int, portKnown bool, domain, reason string) {
	if c.logger == nil {
		return
	}

	fields := make([]zap.Field, 0, 5)
	fields = append(fields,
		zap.String("remote_ip", peer.String()),
		zap.String("mode", c.mode.String()),
		zap.String("reason", reason),
	)
	if portKnown {
		fields = append(fields, zap.Int("local_port", port))
	}
	if domain != "" {
		fields = append(fields, zap.String("domain", domain))
	}
	c.logger.Debug("rejected connection by IP filter", fields...)
}

func (c *Config) logDroppedPacket(peer netip.Addr, port int, portKnown bool) {
	if c.logger == nil {
		return
	}

	fields := make([]zap.Field, 0, 4)
	fields = append(fields,
		zap.String("remote_ip", peer.String()),
		zap.String("mode", c.mode.String()),
		zap.String("reason", "ip_list"),
	)
	if portKnown {
		fields = append(fields, zap.Int("local_port", port))
	}
	c.logger.Debug("dropped UDP packet by IP filter", fields...)
}

func (c *Config) logNoPeer(addr net.Addr) {
	if c.logger == nil {
		return
	}
	remote := ""
	if addr != nil {
		remote = addr.String()
	}
	c.logger.Debug("not filtering connection without an IP peer", zap.String("remote", remote))
}
