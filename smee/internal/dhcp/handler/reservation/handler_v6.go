package reservation

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"

	"github.com/go-logr/logr"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/tinkerbell/tinkerbell/smee/internal/dhcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/net/ipv6"
)

// setDefaultsV6 ensures fields HandleV6 reads from are usable even if
// the operator left them nil. Mirrors setDefaults for the v4 path.
//
// ServerDUID falls back to a synthetic DUID-LL — that's enough to
// satisfy "the server includes Server Identifier in every response"
// without forcing every integration test to pre-build a DUID. Production
// deployments should set ServerDUID explicitly to a stable value
// (typically DUID-LL from the listening interface) so DHCPv6 clients
// can correlate state.
func (h *Handler) setDefaultsV6() {
	h.setDefaults()
	if h.ServerDUID == nil {
		h.ServerDUID = &dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0},
		}
	}
}

// HandleV6 implements server.HandlerV6 — the listener dispatches every
// parsed DHCPv6 message here.
//
// Currently wires:
//   - Solicit → Advertise
//   - Request → Reply
//   - Release → no response (reservations are static; matches v4 path).
//
// Renew/Rebind/Confirm/InformationRequest are recognised but dropped —
// they're not part of the netboot fast-path and replying half-finished
// could short-circuit a dual-stack node.
//
// Backend lookup is MAC-keyed for now. When the DUID has no link-layer
// address (DUID-EN, DUID-UUID) we drop the message rather than
// synthesize a response; DUID-keyed lookup is a follow-up requiring a
// BackendReader-API change.
func (h *Handler) HandleV6(ctx context.Context, conn *ipv6.PacketConn, p dhcp.PacketV6) {
	h.setDefaultsV6()
	if p.Pkt == nil {
		h.Log.Error(errors.New("incoming v6 packet is nil"), "not able to respond when the incoming packet is nil")
		return
	}
	if conn == nil {
		h.Log.Error(errors.New("v6 connection is nil"), "not able to respond when the connection is nil")
		return
	}

	info := dhcp.NewInfoV6(p.Pkt)
	if info.Pkt == nil {
		h.Log.Info("could not extract inner v6 client message; dropping")
		return
	}

	var ifName string
	if p.Md != nil {
		ifName = p.Md.IfName
	}
	log := h.Log.WithValues(
		"mac", macString(info.Mac),
		"xid", fmt.Sprintf("%x", info.Pkt.TransactionID[:]),
		"interface", ifName,
		"msgType", info.Pkt.MessageType.String(),
	)

	tracer := otel.Tracer(tracerName)
	ctx, span := tracer.Start(
		ctx,
		fmt.Sprintf("DHCPv6 Packet Received: %s", info.Pkt.MessageType.String()),
		trace.WithAttributes(
			attribute.String("DHCPv6.msgType", info.Pkt.MessageType.String()),
			attribute.String("DHCPv6.mac", macString(info.Mac)),
			attribute.String("DHCPv6.userClass", info.UserClass.String()),
			attribute.String("DHCPv6.clientType", info.ClientType.String()),
			attribute.Int("DHCPv6.arch", int(info.Arch)),
			attribute.String("DHCPv6.peer", p.Peer.String()),
			attribute.String("DHCPv6.server.ifname", ifName),
		),
	)
	defer span.End()

	switch info.Pkt.MessageType {
	case dhcpv6.MessageTypeSolicit:
		h.respondV6(ctx, conn, p, info, log, span, buildAdvertise)
	case dhcpv6.MessageTypeRequest:
		h.respondV6(ctx, conn, p, info, log, span, buildReply)
	case dhcpv6.MessageTypeRelease:
		log.Info("received DHCPv6 Release; no response required (reservations are static)")
		span.SetStatus(codes.Ok, "received Release, no response required")
	default:
		log.Info("v6 message type not yet handled; ignoring")
		span.SetStatus(codes.Ok, "v6 message type not yet handled")
	}
}

// replyBuilder turns an incoming v6 client message into the
// corresponding response (Advertise or Reply). A function pointer
// rather than a switch in `respondV6` keeps the shared "lookup
// hardware, decide, send" flow free of message-type branching past
// the initial dispatch.
type replyBuilder func(in *dhcpv6.Message, mods ...dhcpv6.Modifier) (*dhcpv6.Message, error)

func buildAdvertise(in *dhcpv6.Message, mods ...dhcpv6.Modifier) (*dhcpv6.Message, error) {
	return dhcpv6.NewAdvertiseFromSolicit(in, mods...)
}

func buildReply(in *dhcpv6.Message, mods ...dhcpv6.Modifier) (*dhcpv6.Message, error) {
	return dhcpv6.NewReplyFromMessage(in, mods...)
}

// respondV6 is the shared "lookup hardware, decide, build response,
// send" flow used by both Solicit→Advertise and Request→Reply. The
// only thing that differs between those paths is which response
// message we construct — passed in as `build`.
func (h *Handler) respondV6(
	ctx context.Context,
	conn *ipv6.PacketConn,
	p dhcp.PacketV6,
	info dhcp.InfoV6,
	log logr.Logger,
	span trace.Span,
	build replyBuilder,
) {
	if info.Mac == nil {
		log.Info("v6 message has no MAC-bearing DUID; dropping (DUID-keyed lookup not yet implemented)")
		span.SetStatus(codes.Ok, "no MAC available; dropped")
		return
	}

	d, _, err := h.readBackend(ctx, info.Mac)
	if err != nil {
		if hardwareNotFound(err) {
			span.SetStatus(codes.Ok, "no reservation found")
			return
		}
		log.Info("error reading from backend", "error", err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	if d.Disabled {
		log.Info("DHCP is disabled for this MAC address, no v6 response sent")
		span.SetStatus(codes.Ok, "disabled DHCP response")
		return
	}

	// Server ID is always present. Option 59 (Boot File URL) joins
	// when netboot is enabled and the client passes RFC 5970
	// validation — same gate the v4 path uses for boot-option
	// emission. An empty URL means BootURL couldn't construct one
	// (missing IPXEBinary or no configured server), in which case
	// we silently omit Option 59 rather than emit a malformed URL.
	mods := []dhcpv6.Modifier{dhcpv6.WithServerID(h.ServerDUID)}
	if h.Netboot.Enabled && info.IsNetbootClient == nil {
		var ipxeScript *url.URL
		if h.Netboot.IPXEScriptURLV6 != nil {
			ipxeScript = h.Netboot.IPXEScriptURLV6(info.Pkt)
		}
		bootURL := info.BootURL(
			h.Netboot.UserClass,
			ipxeScript,
			h.Netboot.IPXEBinServerHTTP,
			h.Netboot.IPXEBinServerTFTP.String(),
		)
		if bootURL != "" {
			mods = append(mods, dhcpv6.WithOption(dhcpv6.OptBootFileURL(bootURL)))
		}
	}

	reply, err := build(info.Pkt, mods...)
	if err != nil {
		log.Error(err, "failed to build v6 response")
		span.SetStatus(codes.Error, err.Error())
		return
	}

	cm := &ipv6.ControlMessage{}
	if p.Md != nil {
		cm.IfIndex = p.Md.IfIndex
	}
	if _, err := conn.WriteTo(reply.ToBytes(), cm, p.Peer); err != nil {
		log.Error(err, "failed to send v6 response")
		span.SetStatus(codes.Error, err.Error())
		return
	}
	log.Info("sent DHCPv6 response", "reply", reply.MessageType.String())
	span.SetStatus(codes.Ok, "sent DHCPv6 response")
}

// macString is a small helper so log lines stay readable when Mac is
// nil (DUID without link-layer address). net.HardwareAddr.String() on
// a nil receiver returns "" which makes log lines confusing.
func macString(m net.HardwareAddr) string {
	if m == nil {
		return "<no-mac>"
	}
	return m.String()
}
