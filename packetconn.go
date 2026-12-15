package ipguard

import "net"

// filterPacketConn silently discards UDP datagrams from peers that the IP rule
// rejects. UDP has no connection to close; dropping the packet produces no
// response on the wire.
type filterPacketConn struct {
	net.PacketConn

	cfg       *Config
	port      int
	portKnown bool
}

func (p *filterPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.PacketConn.ReadFrom(buf)
		if err != nil {
			return n, addr, err
		}

		peer, ok := peerIP(addr)
		if !ok {
			return n, addr, nil
		}
		if !p.cfg.dropPacket(peer, p.port, p.portKnown) {
			return n, addr, nil
		}

		p.cfg.logDroppedPacket(peer, p.port, p.portKnown)
	}
}
