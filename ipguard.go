// Package ipguard provides Caddy modules that filter connections against CIDR
// allow and deny lists. Filtering happens in listener and packet connection
// wrappers, before Caddy's TLS stack or HTTP server processes the traffic.
// Rejected TCP connections are closed without a single byte being written to
// them.
package ipguard

import (
	"net"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func init() {
	caddy.RegisterModule(new(ListenerWrapper))
	caddy.RegisterModule(new(PacketConnWrapper))
}

// ListenerWrapper filters TCP connections handled by Caddy's HTTP servers.
// It must be configured before the tls listener wrapper so that it can see raw
// TLS ClientHello messages and close connections before the TLS handshake
// starts.
type ListenerWrapper struct {
	Config
}

// CaddyModule returns the Caddy module information.
func (*ListenerWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.listeners.ip_guard",
		New: func() caddy.Module { return new(ListenerWrapper) },
	}
}

// WrapListener wraps l with the configured IP filter.
func (w *ListenerWrapper) WrapListener(l net.Listener) net.Listener {
	return &filterListener{Listener: l, cfg: &w.Config}
}

// PacketConnWrapper filters UDP packets used by Caddy's HTTP/3 server.
// HTTP/3 requires a second wrapper because it does not use Caddy's TCP
// listeners.
type PacketConnWrapper struct {
	Config
}

// CaddyModule returns the Caddy module information.
func (*PacketConnWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.packetconns.ip_guard",
		New: func() caddy.Module { return new(PacketConnWrapper) },
	}
}

// Provision sets up the packet connection wrapper. QUIC encrypts the SNI, so
// domain scopes cannot be evaluated per request here. When domains are
// configured, the IP rule is therefore applied to every QUIC connection on the
// scoped ports; this is conservative and prevents a domain-scoped rule from
// being bypassed over HTTP/3.
func (w *PacketConnWrapper) Provision(ctx caddy.Context) error {
	if err := w.Config.Provision(ctx); err != nil {
		return err
	}
	if w.domains.configured() {
		w.logger.Warn("ip_guard: HTTP/3 traffic cannot be matched by domain; applying the IP rule to all domains on the scoped ports")
	}
	return nil
}

// WrapPacketConn wraps pc with the configured IP filter.
func (w *PacketConnWrapper) WrapPacketConn(pc net.PacketConn) net.PacketConn {
	port, portKnown := localPort(pc.LocalAddr())
	return &filterPacketConn{
		PacketConn: pc,
		cfg:        &w.Config,
		port:       port,
		portKnown:  portKnown,
	}
}

// Interface guards.
var (
	_ caddy.Module          = (*ListenerWrapper)(nil)
	_ caddy.Provisioner     = (*ListenerWrapper)(nil)
	_ caddy.CleanerUpper    = (*ListenerWrapper)(nil)
	_ caddy.ListenerWrapper = (*ListenerWrapper)(nil)
	_ caddyfile.Unmarshaler = (*ListenerWrapper)(nil)

	_ caddy.Module            = (*PacketConnWrapper)(nil)
	_ caddy.Provisioner       = (*PacketConnWrapper)(nil)
	_ caddy.CleanerUpper      = (*PacketConnWrapper)(nil)
	_ caddy.PacketConnWrapper = (*PacketConnWrapper)(nil)
	_ caddyfile.Unmarshaler   = (*PacketConnWrapper)(nil)
)
