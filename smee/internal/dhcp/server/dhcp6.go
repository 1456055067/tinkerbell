package server

import (
	"context"
	"errors"
	"net"

	"github.com/go-logr/logr"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/server6"
	dp "github.com/tinkerbell/tinkerbell/smee/internal/dhcp"
	"golang.org/x/net/ipv6"
)

// HandlerV6 is the DHCPv6 counterpart of Handler. We use a separate
// interface rather than a generic one so the v4 contract (which exposes
// `*ipv4.PacketConn`) keeps its existing shape unchanged.
type HandlerV6 interface {
	HandleV6(ctx context.Context, conn *ipv6.PacketConn, d dp.PacketV6)
}

// DHCPv6 represents a DHCPv6 server object. Mirrors the v4 DHCP struct
// in this package; kept separate so the v4 and v6 listeners can run
// side-by-side on the same Smee process.
type DHCPv6 struct {
	Conn     net.PacketConn
	Handlers []HandlerV6
	Logger   logr.Logger
}

// Serve runs the read loop. Blocks until ctx is cancelled or the
// underlying conn errors.
//
// The loop is intentionally a near-copy of the v4 Serve loop so that
// the two stay structurally aligned during ongoing fork maintenance —
// changes to one almost always want the same change in the other, and
// a parallel layout makes that easy to spot in review.
func (s *DHCPv6) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	s.Logger.V(1).Info("DHCPv6 server listening on", "addr", s.Conn.LocalAddr())

	nConn := ipv6.NewPacketConn(s.Conn)
	// Track which interface a packet arrived on so handlers can scope
	// responses (matches the v4 listener's behaviour). Best-effort —
	// on platforms or sockets where this fails, we proceed without
	// interface metadata rather than refusing to serve.
	if err := nConn.SetControlMessage(ipv6.FlagInterface, true); err != nil {
		s.Logger.Info("error setting v6 control message; continuing without interface metadata", "err", err)
	}

	defer func() {
		_ = nConn.Close()
	}()
	for {
		// DHCPv6 messages are typically small but the protocol allows
		// up to the link MTU. 4096 mirrors the v4 path and is plenty
		// for any realistic Solicit / Request / Renew.
		rbuf := make([]byte, 4096)
		n, cm, peer, err := nConn.ReadFrom(rbuf)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			s.Logger.Info("error reading from v6 packet conn", "err", err)
			return err
		}

		m, err := dhcpv6.FromBytes(rbuf[:n])
		if err != nil {
			s.Logger.Info("error parsing DHCPv6 request", "err", err)
			continue
		}

		var ifName string
		var ifIndex int
		if cm != nil {
			ifIndex = cm.IfIndex
			if ni, err := net.InterfaceByIndex(cm.IfIndex); err == nil {
				ifName = ni.Name
			}
		}

		for _, handler := range s.Handlers {
			go handler.HandleV6(ctx, nConn, dp.PacketV6{
				Peer: peer,
				Pkt:  m,
				Md:   &dp.Metadata{IfName: ifName, IfIndex: ifIndex},
			})
		}
	}
}

// Close closes the underlying UDP listener.
func (s *DHCPv6) Close() error {
	return s.Conn.Close()
}

// NewServerV6 initializes a DHCPv6 listener. Mirrors NewServer (v4):
//
//   - `ifname` selects the interface to bind / join multicast on (may
//     be empty for the unspecified interface, useful in tests).
//   - `addr` is the listen address. Nil means `[::]:547`. If addr is
//     the wildcard on port 547, the canonical DHCPv6 multicast groups
//     (`ff02::1:2`, `ff05::1:3`) are joined on the interface — matching
//     the behaviour of upstream `server6.NewServer`.
func NewServerV6(ifname string, addr *net.UDPAddr, handlers ...HandlerV6) (*DHCPv6, error) {
	if addr == nil {
		addr = &net.UDPAddr{IP: net.IPv6unspecified, Port: dhcpv6.DefaultServerPort}
	}

	conn, err := server6.NewIPv6UDPConn(ifname, addr)
	if err != nil {
		return nil, err
	}

	var iface *net.Interface
	if ifname != "" {
		iface, err = net.InterfaceByName(ifname)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}

	// Join the canonical DHCPv6 multicast groups when bound on the
	// well-known port. We accept partial-join failures (one group
	// succeeded, the other didn't) only if at least one joined —
	// otherwise the listener is effectively unreachable for relayed
	// or unicast-to-multicast clients and we surface the error.
	if addr.Port == dhcpv6.DefaultServerPort && (addr.IP == nil || addr.IP.IsUnspecified()) {
		p := ipv6.NewPacketConn(conn)
		var joined int
		var lastErr error
		for _, g := range []net.IP{dhcpv6.AllDHCPRelayAgentsAndServers, dhcpv6.AllDHCPServers} {
			if jerr := p.JoinGroup(iface, &net.UDPAddr{IP: g, Port: dhcpv6.DefaultServerPort}); jerr != nil {
				lastErr = jerr
				continue
			}
			joined++
		}
		if joined == 0 && lastErr != nil {
			_ = conn.Close()
			return nil, errors.Join(errors.New("failed to join any DHCPv6 multicast group"), lastErr)
		}
	}

	return &DHCPv6{
		Conn:     conn,
		Handlers: handlers,
		Logger:   logr.Discard(),
	}, nil
}
