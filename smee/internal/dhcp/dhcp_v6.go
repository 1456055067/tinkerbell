package dhcp

import (
	"net"

	"github.com/insomniacslk/dhcp/dhcpv6"
)

// PacketV6 is the DHCPv6 counterpart of Packet. We deliberately keep it
// separate from the v4 Packet rather than retrofitting a generic shape
// onto the existing type — mirrors how insomniacslk/dhcp separates its
// dhcpv4 and dhcpv6 packages and minimizes blast radius on the existing
// v4 handler code while DHCPv6 support is built up.
type PacketV6 struct {
	// Peer is the address of the client that sent the DHCPv6 message.
	// Typically an `*net.UDPAddr` whose IP is the client's link-local
	// address; relay-forwarded messages put the relay's address here.
	Peer net.Addr
	// Pkt is the DHCPv6 message. May be a relay-forwarded message
	// (`*dhcpv6.RelayMessage`); handlers should unwrap with
	// `dhcpv6.DecapsulateRelay` before inspecting the inner message.
	Pkt dhcpv6.DHCPv6
	// Md is the receive-side metadata (interface name/index). Shared
	// with the v4 Packet — interface tracking is family-agnostic.
	Md *Metadata
}
